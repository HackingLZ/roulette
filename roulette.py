#!/usr/bin/env python3
"""Windows research roulette: inventory, reserve, and track components. Stdlib only."""

from __future__ import annotations

import argparse
import base64
import fnmatch
import gzip
import hashlib
import json
import math
import os
import platform
import random
import re
import shlex
import socket
import sqlite3
import stat
import string
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

SCHEMA_VERSION = 2
CATALOG = Path(__file__).with_name("catalog.json")
REMOTE_COLLECTOR = Path(__file__).with_name("collect_windows.ps1")
FOCUSES = {"lpe", "rce", "lateral"}
EXTENSIONS = {
    ".exe",
    ".dll",
    ".sys",
    ".ocx",
    ".cpl",
    ".drv",
    ".scr",
    ".acm",
    ".ax",
    ".tsp",
    ".efi",
}
MACHINES = {
    0x14C: "x86",
    0x8664: "x64",
    0xAA64: "arm64",
    0xA641: "arm64ec",
    0xA64E: "arm64x",
    0x1C4: "arm",
    0x200: "ia64",
}
STATES = ("pending", "in_progress", "done", "skipped")
RNG = random.SystemRandom()
RANKING_SCHEMA = "windows-roulette/component-v1"
GOAL_TEMPLATE = Path(__file__).with_name("goal.tmpl.md")
GOAL_ROW_LIMIT = 30
SQLITE_MAX_INTEGER = 2**63 - 1
# C0, DEL, C1, and the Unicode line and paragraph separators.
CONTROL_CLASS = r"\x00-\x1f\x7f-\x9f\u2028\u2029"

SCHEMA = """
CREATE TABLE IF NOT EXISTS components (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, family TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '', focus TEXT NOT NULL DEFAULT '[]',
    patterns TEXT NOT NULL DEFAULT '[]', origin TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending','in_progress','done','skipped')),
    lease_token TEXT, lease_until REAL, worker TEXT,
    attempts INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
    report TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL,
    CHECK ((status = 'in_progress' AND lease_token IS NOT NULL
            AND lease_until IS NOT NULL)
        OR (status != 'in_progress' AND lease_token IS NULL
            AND lease_until IS NULL))
);
CREATE TABLE IF NOT EXISTS artifacts (
    sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, machine TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS component_artifacts (
    component_id TEXT NOT NULL REFERENCES components(id),
    sha256 TEXT NOT NULL REFERENCES artifacts(sha256),
    first_seen REAL NOT NULL, last_seen REAL NOT NULL,
    PRIMARY KEY(component_id, sha256)
);
CREATE TABLE IF NOT EXISTS locations (
    component_id TEXT NOT NULL REFERENCES components(id),
    source TEXT NOT NULL, path TEXT NOT NULL,
    sha256 TEXT NOT NULL REFERENCES artifacts(sha256),
    build TEXT NOT NULL DEFAULT '', observed_at REAL NOT NULL,
    inventory_run_id TEXT REFERENCES inventory_runs(id),
    PRIMARY KEY(component_id, source, path)
);
CREATE INDEX IF NOT EXISTS locations_hash ON locations(component_id, sha256);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, component_id TEXT NOT NULL REFERENCES components(id),
    action TEXT NOT NULL, at REAL NOT NULL, worker TEXT, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_component ON events(component_id, id);
CREATE TABLE IF NOT EXISTS inventory_runs (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL,
    started_at REAL NOT NULL, completed_at REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('complete','partial')),
    metadata TEXT NOT NULL, summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS run_artifacts (
    run_id TEXT NOT NULL REFERENCES inventory_runs(id),
    component_id TEXT NOT NULL REFERENCES components(id),
    sha256 TEXT NOT NULL REFERENCES artifacts(sha256), path TEXT NOT NULL,
    PRIMARY KEY(run_id,component_id,path)
);
CREATE INDEX IF NOT EXISTS runs_source ON inventory_runs(source,completed_at);
"""


class RouletteError(Exception):
    """A concise, user-actionable error."""


def emit(value):
    # ASCII escapes keep redirected JSON usable on legacy Windows code pages.
    print(json.dumps(value, indent=2))


def iso(timestamp):
    return (
        datetime.fromtimestamp(timestamp, UTC).isoformat()
        if timestamp is not None
        else None
    )


def required_text(value, field):
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise RouletteError(f"{field} must be a nonempty string without NUL characters")
    return value


def single_line(value, field):
    """Reject characters that could end the line an inventory string is printed on.

    Names, paths, and labels come from the inventoried host and are copied into
    generated prompts, where a line break would let them read as instructions.
    """
    if re.search(f"[{CONTROL_CLASS}]", value):
        raise RouletteError(f"{field} must not contain control characters: {value!a}")
    return value


def validate_catalog(entries):
    if not isinstance(entries, list):
        raise RouletteError("catalog must be a JSON array")
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise RouletteError("each catalog entry must be an object")
        key = required_text(entry.get("id"), "id")
        if not re.fullmatch(r"[a-z][a-z0-9_.-]*", key) or key in seen:
            raise RouletteError(f"invalid or duplicate catalog id: {key}")
        seen.add(key)
        for field in ("name", "family", "description"):
            required_text(entry.get(field), field)
        focus = entry.get("focus", [])
        if not isinstance(focus, list) or any(
            not isinstance(x, str) or x not in FOCUSES for x in focus
        ):
            raise RouletteError(f"invalid focus in {key}; use lpe, rce, lateral")
        patterns = entry.get("patterns", [])
        if not isinstance(patterns, list):
            raise RouletteError(f"patterns must be an array in {key}")
        for pattern in patterns:
            required_text(pattern, "pattern")
            if "/" in pattern or "\\" in pattern:
                raise RouletteError(f"patterns match basenames only: {pattern}")
    return entries


class Store:
    def __init__(self, path, create=False):
        if not create and not Path(path).is_file():
            raise RouletteError(f"database does not exist: {path}; run init first")
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, SCHEMA_VERSION) or (not create and version == 0):
            self.close()
            raise RouletteError(f"unsupported database schema: {version}")
        if create:
            self.db.execute("PRAGMA journal_mode = WAL")
            self.db.executescript(SCHEMA)
            self.db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def close(self):
        self.db.close()

    @contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def event(self, key, action, worker=None, **detail):
        self.db.execute(
            "INSERT INTO events(component_id, action, at, worker, detail) "
            "VALUES (?,?,?,?,?)",
            (key, action, time.time(), worker, json.dumps(detail)),
        )

    def seed(self, entries):
        entries = validate_catalog(entries)
        now = time.time()
        with self.transaction():
            for item in entries:
                self.db.execute(
                    """
                    INSERT INTO components(
                        id,name,family,description,focus,patterns,origin,
                        created_at,updated_at)
                    VALUES (?,?,?,?,?,?,'catalog',?,?)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name, family=excluded.family,
                        description=excluded.description, focus=excluded.focus,
                        patterns=excluded.patterns
                    """,
                    (
                        item["id"],
                        item["name"],
                        item["family"],
                        item["description"],
                        json.dumps(item.get("focus", [])),
                        json.dumps(item.get("patterns", [])),
                        now,
                        now,
                    ),
                )
        return len(entries)

    def matchers(self):
        return [
            (row["id"], json.loads(row["patterns"]))
            for row in self.db.execute(
                "SELECT id,patterns FROM components WHERE origin='catalog' ORDER BY id"
            )
        ]

    def add_record(self, record, matchers, run_id=None):
        """Called inside a batch transaction. Observations never reset hunt state."""
        name = record["name"].casefold()
        matches = [
            key
            for key, patterns in matchers
            if any(fnmatch.fnmatchcase(name, p.casefold()) for p in patterns)
        ]
        if len(matches) > 1:
            raise RouletteError(
                f"ambiguous catalog match for {name}: {', '.join(matches)}; "
                "make patterns disjoint"
            )
        now = time.time()
        if matches:
            key = matches[0]
        else:
            key = f"binary:{name}"
            suffix = Path(name).suffix
            family = (
                "uncatalogued-drivers"
                if suffix in {".sys", ".drv"}
                else "uncatalogued-binaries"
            )
            self.db.execute(
                """
                INSERT OR IGNORE INTO components(
                    id,name,family,description,origin,created_at,updated_at)
                VALUES (?,?,?,?,'discovered',?,?)
                """,
                (
                    key,
                    record["name"],
                    family,
                    (
                        "Discovered PE binary; subsystem and research focus have "
                        "not been classified."
                    ),
                    now,
                    now,
                ),
            )
        self.db.execute(
            "INSERT OR IGNORE INTO artifacts VALUES (?,?,?)",
            (record["sha256"], record["size"], record["machine"]),
        )
        stored = self.db.execute(
            "SELECT size,machine FROM artifacts WHERE sha256=?", (record["sha256"],)
        ).fetchone()
        if (stored["size"], stored["machine"]) != (record["size"], record["machine"]):
            raise RouletteError(
                f"conflicting size or machine for SHA-256 {record['sha256']}"
            )
        observed = record.get("observed_at", now)
        self.db.execute(
            """
            INSERT INTO component_artifacts VALUES (?,?,?,?)
            ON CONFLICT(component_id,sha256) DO UPDATE SET
                first_seen=min(component_artifacts.first_seen,excluded.first_seen),
                last_seen=max(component_artifacts.last_seen,excluded.last_seen)
            """,
            (key, record["sha256"], observed, observed),
        )
        self.db.execute(
            """
            INSERT INTO locations(
                component_id,source,path,sha256,build,observed_at,inventory_run_id)
            VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(component_id,source,path) DO UPDATE SET
                sha256=excluded.sha256, build=excluded.build,
                observed_at=excluded.observed_at,
                inventory_run_id=CASE
                    WHEN excluded.inventory_run_id IS NOT NULL
                        THEN excluded.inventory_run_id
                    WHEN excluded.sha256=locations.sha256
                        AND excluded.observed_at=locations.observed_at
                        AND excluded.build=locations.build
                        THEN locations.inventory_run_id
                    ELSE NULL END
            WHERE excluded.observed_at >= locations.observed_at
            """,
            (
                key,
                record["source"],
                record["path"],
                record["sha256"],
                record.get("build", ""),
                observed,
                run_id,
            ),
        )
        if run_id:
            self.db.execute(
                "INSERT INTO run_artifacts VALUES (?,?,?,?)",
                (run_id, key, record["sha256"], record["path"]),
            )
        return key

    def details(self, key):
        row = self.db.execute("SELECT * FROM components WHERE id=?", (key,)).fetchone()
        if row is None:
            raise RouletteError(f"unknown component: {key}")
        result = dict(row)
        for field in ("focus", "patterns"):
            result[field] = json.loads(result[field])
        for field in ("created_at", "updated_at", "lease_until"):
            result[field] = iso(result[field])
        artifacts = []
        for artifact in self.db.execute(
            """
            SELECT a.*,ca.first_seen,ca.last_seen FROM component_artifacts ca
            JOIN artifacts a USING(sha256) WHERE ca.component_id=?
            ORDER BY ca.last_seen DESC, a.sha256
            """,
            (key,),
        ):
            item = dict(artifact)
            item["first_seen"], item["last_seen"] = (
                iso(item["first_seen"]),
                iso(item["last_seen"]),
            )
            item["locations"] = [
                dict(location)
                for location in self.db.execute(
                    """
                    SELECT source,path,build,observed_at,inventory_run_id
                    FROM locations WHERE component_id=? AND sha256=?
                    ORDER BY observed_at DESC,source,path
                    """,
                    (key, item["sha256"]),
                )
            ]
            for location in item["locations"]:
                location["observed_at"] = iso(location["observed_at"])
            artifacts.append(item)
        result["artifacts"] = artifacts
        result["inventory_required"] = not bool(artifacts)
        result["lease_expired"] = (
            row["status"] == "in_progress" and row["lease_until"] <= time.time()
        )
        return result

    def inventory_runs(self, source=None, run_id=None):
        query = "SELECT * FROM inventory_runs WHERE 1=1"
        params = []
        for field, value in (("source", source), ("id", run_id)):
            if value:
                query += f" AND {field}=?"
                params.append(value)
        rows = [
            dict(row)
            for row in self.db.execute(query + " ORDER BY completed_at DESC,id", params)
        ]
        for row in rows:
            for field in ("metadata", "summary"):
                row[field] = json.loads(row[field])
            for field in ("started_at", "completed_at"):
                row[field] = iso(row[field])
        if run_id and not rows:
            raise RouletteError(f"unknown inventory run: {run_id}")
        return rows

    def sources(self):
        result = []
        seen = set()
        for run in self.inventory_runs():
            if run["source"] in seen:
                continue
            seen.add(run["source"])
            metadata = run["metadata"]
            result.append(
                {
                    "source": run["source"],
                    "target": run["target"],
                    "latest_run_id": run["id"],
                    "completed_at": run["completed_at"],
                    "status": run["status"],
                    "hostname": metadata["hostname"],
                    "caption": metadata["caption"],
                    "full_build": metadata["full_build"],
                    "display_version": metadata.get("display_version"),
                    "architecture": metadata["architecture"],
                    "hotfix_count": len(metadata["hotfixes"]),
                    "patch_query_status": metadata["patch_query"]["status"],
                }
            )
        return result

    def pick(
        self,
        worker,
        lease_seconds,
        strategy="balanced",
        family=None,
        focus=None,
        inventoried_only=False,
        source=None,
        ranking=None,
    ):
        with self.transaction():
            now = time.time()
            expired = self.db.execute(
                "SELECT id,worker FROM components "
                "WHERE status='in_progress' AND lease_until<=?",
                (now,),
            ).fetchall()
            for row in expired:
                self.db.execute(
                    """UPDATE components SET status='pending',lease_token=NULL,
                    lease_until=NULL,worker=NULL,updated_at=? WHERE id=?""",
                    (now, row["id"]),
                )
                self.event(row["id"], "expired", row["worker"])
            query = "SELECT id,family,focus FROM components c WHERE status='pending'"
            params = []
            if family:
                query += " AND family=?"
                params.append(family)
            if source:
                query += (
                    " AND EXISTS(SELECT 1 FROM locations l"
                    " WHERE l.component_id=c.id AND l.source=?)"
                )
                params.append(source)
            elif inventoried_only:
                query += (
                    " AND EXISTS(SELECT 1 FROM component_artifacts ca"
                    " WHERE ca.component_id=c.id)"
                )
            candidates = self.db.execute(query, params).fetchall()
            if focus:
                candidates = [
                    row for row in candidates if focus in json.loads(row["focus"])
                ]
            if not candidates:
                return None
            if ranking is not None:
                eligible = {row["id"] for row in candidates}
                chosen = next((key for key in ranking if key in eligible), None)
                if chosen is None:
                    return None
            else:
                if strategy == "balanced":
                    chosen_family = RNG.choice(
                        sorted({row["family"] for row in candidates})
                    )
                    candidates = [
                        row for row in candidates if row["family"] == chosen_family
                    ]
                chosen = RNG.choice(candidates)["id"]
            token = str(uuid.uuid4())
            self.db.execute(
                """UPDATE components SET status='in_progress',lease_token=?,
                lease_until=?,worker=?,attempts=attempts+1,updated_at=?
                WHERE id=?""",
                (token, now + lease_seconds, worker, now, chosen),
            )
            self.event(
                chosen,
                "reserved",
                worker,
                token=token,
                lease_seconds=lease_seconds,
                strategy="ranked" if ranking is not None else strategy,
            )
            return self.details(chosen)

    def ranking_candidates(
        self, source=None, family=None, focus=None, catalog_only=False
    ):
        """Yield one bounded evidence card per eligible, inventoried component.

        Makes no reservations.
        """
        query = """SELECT c.id,c.name,c.family,c.description,c.focus,c.origin
                   FROM components c WHERE (c.status='pending'
                   OR (c.status='in_progress' AND c.lease_until<=?))"""
        params = [time.time()]
        if family:
            query += " AND c.family=?"
            params.append(family)
        if catalog_only:
            query += " AND c.origin='catalog'"
        for row in self.db.execute(query + " ORDER BY c.id", params).fetchall():
            candidate = dict(row)
            candidate["focus"] = json.loads(candidate["focus"])
            if focus and focus not in candidate["focus"]:
                continue
            where = "l.component_id=?"
            values = [candidate["id"]]
            if source:
                where += " AND l.source=?"
                values.append(source)
            total = self.db.execute(
                f"SELECT count(DISTINCT l.sha256) FROM locations l WHERE {where}",
                values,
            ).fetchone()[0]
            if not total:
                continue
            samples = []
            for artifact in self.db.execute(
                f"""SELECT a.sha256,a.size,a.machine,
                    MAX(l.observed_at) last_observed,count(*) location_count
                    FROM locations l JOIN artifacts a USING(sha256)
                    WHERE {where} GROUP BY a.sha256
                    ORDER BY last_observed DESC,a.sha256 LIMIT 3""",
                values,
            ).fetchall():
                sample = dict(artifact)
                sample["last_observed"] = iso(sample["last_observed"])
                sample["locations"] = []
                for location in self.db.execute(
                    f"""SELECT l.source,l.path,l.build,l.observed_at,l.inventory_run_id
                        FROM locations l WHERE {where} AND l.sha256=?
                        ORDER BY l.observed_at DESC,l.source,l.path LIMIT 2""",
                    [*values, artifact["sha256"]],
                ):
                    item = dict(location)
                    item["observed_at"] = iso(item["observed_at"])
                    sample["locations"].append(item)
                samples.append(sample)
            candidate.update(
                ranking_schema=RANKING_SCHEMA,
                observed_artifact_count=total,
                artifact_samples=samples,
                evidence_level=(
                    "inventory metadata and catalog hypotheses; "
                    "no code analysis or reachability verification"
                ),
            )
            yield candidate

    def finish(self, key, token, action, note="", report=None, lease_seconds=86400):
        with self.transaction():
            now = time.time()
            row = self.db.execute(
                "SELECT * FROM components WHERE id=?", (key,)
            ).fetchone()
            if row is None:
                raise RouletteError(f"unknown component: {key}")
            if (
                row["status"] != "in_progress"
                or row["lease_token"] != token
                or row["lease_until"] <= now
            ):
                raise RouletteError(
                    "reservation is missing, expired, or owned by another worker; "
                    "reserve again"
                )
            if action == "heartbeat":
                # Generated goals heartbeat with the default length, which must
                # not cut short a longer lease chosen at pick.
                lease_until = max(row["lease_until"], now + lease_seconds)
                self.db.execute(
                    "UPDATE components SET lease_until=?,updated_at=? WHERE id=?",
                    (lease_until, now, key),
                )
            else:
                state = {"done": "done", "skip": "skipped", "release": "pending"}[
                    action
                ]
                self.db.execute(
                    """UPDATE components SET status=?,lease_token=NULL,lease_until=NULL,
                    worker=NULL,note=?,report=?,updated_at=? WHERE id=?""",
                    (state, note, report, now, key),
                )
            self.event(key, action, row["worker"], note=note, report=report)
            return self.details(key)

    def reopen(self, key, note):
        with self.transaction():
            row = self.db.execute(
                "SELECT status FROM components WHERE id=?", (key,)
            ).fetchone()
            if row is None:
                raise RouletteError(f"unknown component: {key}")
            if row["status"] not in ("done", "skipped"):
                raise RouletteError(
                    "reopen requires a done or skipped component; "
                    "release an active reservation instead"
                )
            self.db.execute(
                "UPDATE components SET status='pending',note=?,report=NULL,"
                "updated_at=? WHERE id=?",
                (note, time.time(), key),
            )
            self.event(key, "reopened", note=note)
            return self.details(key)

    def history(self, key):
        self.details(key)  # Validate the identifier, including when history is empty.
        rows = [
            dict(row)
            for row in self.db.execute(
                "SELECT * FROM events WHERE component_id=? ORDER BY id", (key,)
            )
        ]
        for row in rows:
            row["at"], row["detail"] = iso(row["at"]), json.loads(row["detail"])
        return rows

    def list_components(self, status=None, family=None):
        query = """SELECT c.id,c.name,c.family,c.status,c.attempts,c.lease_until,
            c.focus,(SELECT count(*) FROM component_artifacts ca
                WHERE ca.component_id=c.id) AS artifact_count
            FROM components c WHERE 1=1"""
        params = []
        for field, value in (("status", status), ("family", family)):
            if value:
                query += f" AND c.{field}=?"
                params.append(value)
        rows = [
            dict(row)
            for row in self.db.execute(query + " ORDER BY c.family,c.name", params)
        ]
        for row in rows:
            row["focus"] = json.loads(row["focus"])
            row["lease_expired"] = (
                row["status"] == "in_progress" and row["lease_until"] <= time.time()
            )
            row["lease_until"] = iso(row["lease_until"])
        return rows

    def stats(self):
        rows = self.list_components()
        totals = {state: sum(r["status"] == state for r in rows) for state in STATES}
        families = {}
        for row in rows:
            counts = families.setdefault(row["family"], {state: 0 for state in STATES})
            counts[row["status"]] += 1
        return {
            "total": len(rows),
            "states": totals,
            "done_percent": round(100 * totals["done"] / len(rows), 2) if rows else 0,
            "inventoried_components": sum(bool(r["artifact_count"]) for r in rows),
            "unique_artifacts": self.db.execute(
                "SELECT count(*) FROM artifacts"
            ).fetchone()[0],
            "expired_reservations": sum(r["lease_expired"] for r in rows),
            "families": families,
            "scope": (
                "Coverage of this database, not of all Windows; skipped is not done."
            ),
        }


def pe_record(path):
    """Read basic PE identity and hash from one open file.

    The file is never loaded or executed.
    """
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        header = stream.read(64)
        if len(header) < 64 or header[:2] != b"MZ":
            return None
        offset = struct.unpack_from("<I", header, 0x3C)[0]
        if offset < 64 or offset + 24 > before.st_size:
            return None
        stream.seek(offset)
        pe = stream.read(24)
        if pe[:4] != b"PE\x00\x00":
            return None
        machine = struct.unpack_from("<H", pe, 4)[0]
        stream.seek(0)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise OSError("file changed while hashing; inventory again")
    return {
        "name": path.name,
        "sha256": digest,
        "size": before.st_size,
        "machine": MACHINES.get(machine, f"0x{machine:04x}"),
    }


def is_link(path):
    # Junctions/reparse points must not escape the selected roots or form cycles.
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & 0x400
    )


def scan_root(root, include_winsxs):
    """Resolve one inventory root, refusing links and unrequested WinSxS scans."""
    root = Path(root).absolute()
    if not include_winsxs and any(part.casefold() == "winsxs" for part in root.parts):
        raise RouletteError("scanning a WinSxS root requires --include-winsxs")
    if not root.is_dir():
        raise RouletteError(f"inventory root is not a directory: {root}")
    if is_link(root):
        raise RouletteError(f"inventory root is a link/reparse point: {root}")
    return root


def excluded(relative, excludes):
    return any(
        fnmatch.fnmatchcase(relative, pattern.casefold()) for pattern in excludes
    )


def scan_file(path, cache, summary):
    """Return the PE identity of one candidate file, or None when it is skipped.

    Hard links are hashed once per scan. Skipped links and non-PE files are
    counted in the summary.
    """
    if is_link(path):
        summary["links_skipped"] += 1
        return None
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        return None
    cache_key = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    # Do not trust zero inode numbers on filesystems which do not provide them.
    if info.st_ino and cache_key in cache:
        record = dict(cache[cache_key]) if cache[cache_key] else None
    else:
        record = pe_record(path)
        if info.st_ino:
            cache[cache_key] = record
    if record is None:
        summary["ignored_non_pe"] += 1
        return None
    single_line(str(path), "path")
    summary["pe_files"] += 1
    return record


def scan(
    roots,
    source,
    build,
    all_files=False,
    excludes=(),
    summary=None,
    include_winsxs=False,
):
    summary = summary if summary is not None else {}
    summary.update(
        files_considered=0,
        pe_files=0,
        ignored_non_pe=0,
        errors=0,
        error_samples=[],
        links_skipped=0,
    )
    seen_paths = set()
    cache = {}

    def error(path, exc):
        summary["errors"] += 1
        if len(summary["error_samples"]) < 20:
            summary["error_samples"].append({"path": str(path), "error": str(exc)})

    for root in roots:
        root = scan_root(root, include_winsxs)
        for directory, dirs, files in os.walk(
            root, followlinks=False, onerror=lambda e: error(e.filename, e)
        ):
            base = Path(directory)
            kept = []
            for dirname in sorted(dirs):
                child = base / dirname
                if not include_winsxs and dirname.casefold() == "winsxs":
                    continue
                if excluded(child.relative_to(root).as_posix().casefold(), excludes):
                    continue
                try:
                    if is_link(child):
                        summary["links_skipped"] += 1
                    else:
                        kept.append(dirname)
                except OSError as exc:
                    error(child, exc)
            dirs[:] = kept
            for filename in sorted(files):
                path = base / filename
                if excluded(path.relative_to(root).as_posix().casefold(), excludes):
                    continue
                if not all_files and path.suffix.casefold() not in EXTENSIONS:
                    continue
                path_key = os.path.normcase(str(path))
                if path_key in seen_paths:
                    continue
                seen_paths.add(path_key)
                summary["files_considered"] += 1
                try:
                    record = scan_file(path, cache, summary)
                except (OSError, RouletteError) as exc:
                    error(path, exc)
                    continue
                if record is not None:
                    yield {
                        **record,
                        "name": filename,
                        "source": source,
                        "path": str(path),
                        "build": build,
                        "observed_at": time.time(),
                    }


def validate_record(record):
    if not isinstance(record, dict):
        raise RouletteError("inventory records must be JSON objects")
    for field in ("name", "path", "source", "machine", "sha256"):
        single_line(required_text(record.get(field), field), field)
    if "/" in record["name"] or "\\" in record["name"]:
        raise RouletteError("inventory name must be a basename")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", record["sha256"]):
        raise RouletteError("inventory sha256 must contain 64 hexadecimal digits")
    size = record.get("size")
    if type(size) is not int or not 0 <= size <= SQLITE_MAX_INTEGER:
        raise RouletteError(
            f"inventory size must be an integer from 0 to {SQLITE_MAX_INTEGER}"
        )
    build = record.get("build", "")
    if not isinstance(build, str):
        raise RouletteError("inventory build must be a string")
    single_line(build, "build")
    if "observed_at" in record:
        timestamp = record["observed_at"]
        if (
            type(timestamp) not in (float, int)
            or not math.isfinite(timestamp)
            or not 0 <= timestamp <= 253402300799
        ):
            raise RouletteError("inventory observed_at must be a valid Unix timestamp")
    return {**record, "sha256": record["sha256"].lower()}


def import_jsonl(store, path):
    matchers = store.matchers()
    count = 0
    components = set()
    # An invalid manifest rolls back the entire import.
    with Path(path).open(encoding="utf-8-sig") as stream, store.transaction():
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                record = validate_record(json.loads(line))
                components.add(store.add_record(record, matchers))
            except (ValueError, RouletteError) as exc:
                raise RouletteError(f"{path}:{line_number}: {exc}") from exc
            count += 1
    return {"records_imported": count, "components_observed": len(components)}


def ssh_command(args, remote_script=None, script_digest=None):
    # SSH receives argv directly, and the only remote shell text is a fixed bootstrap.
    if not re.fullmatch(
        r"[A-Za-z0-9_.@:\\\[\]%-]+", args.target
    ) or args.target.startswith("-"):
        raise RouletteError(
            "SSH target must be a hostname, SSH config alias, or user@host"
        )
    if args.port is not None and not 1 <= args.port <= 65535:
        raise RouletteError("SSH port must be between 1 and 65535")
    command = [
        "ssh",
        "-T",
        "-o",
        f"ConnectTimeout={args.connect_timeout}",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
    ]
    if args.port is not None:
        command += ["-p", str(args.port)]
    if args.ssh_config:
        command += ["-F", str(args.ssh_config)]
    if args.identity:
        command += ["-i", str(args.identity)]
    if args.batch:
        command += ["-o", "BatchMode=yes"]
    bootstrap = (
        "try { "
        "[Console]::Error.WriteLine("
        "'[Windows] SSH connected; receiving collector script...'); "
        "$inputStream = [Console]::OpenStandardInput(); $sizeText = ''; "
        "while ($true) { $b = $inputStream.ReadByte(); if ($b -eq 10) { break }; "
        "if ($b -lt 48 -or $b -gt 57 -or $sizeText.Length -ge 9) "
        "{ throw 'Invalid collector length.' }; "
        "$sizeText += [char]$b }; $size = [int]::Parse($sizeText); "
        "if ($size -lt 1 -or $size -gt 268435456) "
        "{ throw 'Invalid collector size.' }; "
        "$buffer = [byte[]]::new($size); $offset = 0; "
        "$clock = [Diagnostics.Stopwatch]::StartNew(); $nextReport = 5; "
        "while ($offset -lt $size) { "
        "$n = $inputStream.Read("
        "$buffer, $offset, [Math]::Min(65536, $size - $offset)); "
        "if ($n -le 0) { throw 'Collector script was truncated.' }; $offset += $n; "
        "if ($clock.Elapsed.TotalSeconds -ge $nextReport) { "
        "[Console]::Error.WriteLine("
        "('[Windows] Receiving collector: {0}/{1} bytes' -f $offset, $size)); "
        "$nextReport = $clock.Elapsed.TotalSeconds + 5 } }; "
        "$collector = [Text.Encoding]::UTF8.GetString($buffer); "
        "[Console]::Error.WriteLine("
        "'[Windows] Collector received; starting inventory...'); "
        "& ([ScriptBlock]::Create($collector)) "
        "} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
    )
    if remote_script is not None:
        if not re.fullmatch(
            r"\.roulette-collector-[0-9a-f]{32}\.ps1", remote_script
        ) or not re.fullmatch(r"[0-9a-f]{64}", script_digest or ""):
            raise RouletteError("invalid temporary collector name or digest")
        bootstrap = (
            f"$path = Join-Path $env:USERPROFILE '{remote_script}'; try {{ "
            "[Console]::Error.WriteLine("
            "'[Windows] Reading uploaded collector and checkpoint...'); "
            "$bytes = [IO.File]::ReadAllBytes($path); "
            "$h = [Security.Cryptography.SHA256]::Create(); "
            "$digest = [BitConverter]::ToString($h.ComputeHash($bytes))"
            ".Replace('-', '').ToLowerInvariant(); "
            f"$h.Dispose(); if ($digest -cne '{script_digest}') "
            "{ throw 'Uploaded collector hash mismatch.' }; "
            "$collector = [Text.Encoding]::UTF8.GetString($bytes); "
            "[IO.File]::Delete($path); "
            "& ([ScriptBlock]::Create($collector)) "
            "} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
        )
    encoded = base64.b64encode(bootstrap.encode("utf-16le")).decode("ascii")
    command += [
        "--",
        args.target,
        "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " + encoded,
    ]
    return command


def scp_command(args, local_path, remote_name):
    ssh_command(args)  # Apply the same target/port validation.
    if not re.fullmatch(r"\.roulette-collector-[0-9a-f]{32}\.ps1", remote_name):
        raise RouletteError("invalid temporary collector name")
    command = [
        "scp",
        "-s",
        "-q",
        "-o",
        f"ConnectTimeout={args.connect_timeout}",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
    ]
    for flag, value in (
        ("-P", args.port),
        ("-F", args.ssh_config),
        ("-i", args.identity),
    ):
        if value is not None:
            command += [flag, str(value)]
    if args.batch:
        command += ["-B"]
    return command + ["--", str(local_path), f"{args.target}:{remote_name}"]


def wait_with_progress(process, command, args, deadline, report):
    """Wait for a child process until the deadline, reporting while it runs.

    Calls report() every progress interval. The child is killed if the wait
    ends by timeout, interruption, or error.
    """
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, args.timeout)
            try:
                return process.wait(timeout=min(args.progress_interval, remaining))
            except subprocess.TimeoutExpired:
                report()
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()


@contextmanager
def ssh_transport(args, payload, script_path, progress, deadline):
    if len(payload) <= 32768:
        script_path.write_bytes(payload)
        yield ssh_command(args), script_path
        return
    # Windows PowerShell 5.1 can hang on large redirected stdin even with framed
    # reads. OpenSSH's SFTP transport does not use PowerShell to receive bytes.
    remote_name = f".roulette-collector-{uuid.uuid4().hex}.ps1"
    script = payload.split(b"\n", 1)[1]
    script_path.write_bytes(script)
    command = ssh_command(args, remote_name, hashlib.sha256(script).hexdigest())
    progress(f"Uploading {len(script):,} bytes via SFTP (large restart checkpoint)...")

    def still_uploading():
        progress(
            "SFTP upload is still running; waiting for the remote file transfer..."
        )

    try:
        process = subprocess.Popen(
            scp_command(args, script_path, remote_name), stdout=sys.stderr
        )
        code = wait_with_progress(process, "scp", args, deadline, still_uploading)
        if code:
            raise RouletteError(
                f"SFTP upload exited with code {code}; no inventory was imported"
            )
        progress("Upload complete; starting the verified Windows collector...")
        yield command, Path(os.devnull)
    finally:
        # The remote loader deletes the verified file before execution. This also
        # cleans up uploads interrupted before the loader could start, using keys
        # only so Ctrl+C never launches an unexpected password prompt.
        cleanup_args = argparse.Namespace(**{**vars(args), "batch": True})
        cleanup = ssh_command(cleanup_args)
        code = f"[IO.File]::Delete((Join-Path $env:USERPROFILE '{remote_name}'))"
        cleanup[-1] = (
            "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "
            + base64.b64encode(code.encode("utf-16le")).decode()
        )
        unverified = (
            f"Could not verify temporary-upload cleanup; check {remote_name} "
            "in the remote user profile."
        )
        try:
            result = subprocess.run(
                cleanup,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            if result.returncode:
                progress(unverified)
        except (OSError, subprocess.TimeoutExpired):
            progress(unverified)


def inventory_excludes(args):
    return list(args.exclude) + ([] if args.include_winsxs else ["WinSxS", "*/WinSxS"])


def validate_checkpoint_entry(entry):
    if not isinstance(entry, dict):
        raise RouletteError("invalid checkpoint entry")
    required_text(entry.get("path"), "checkpoint path")
    stamp = entry.get("stamp")
    if not isinstance(stamp, str) or not re.fullmatch(r"\d+:\d+:\d+", stamp):
        raise RouletteError("invalid checkpoint file stamp")
    identity = entry.get("identity")
    if identity is not None:
        if not isinstance(identity, dict):
            raise RouletteError("invalid checkpoint PE identity")
        validate_record(
            {
                **identity,
                "name": "cached",
                "path": entry["path"],
                "source": "checkpoint",
            }
        )
        if identity["size"] != int(stamp.split(":", 1)[0]):
            raise RouletteError("checkpoint size does not match file stamp")
    return entry


class SSHCheckpoint:
    """Keep hash hints and an interrupted stream outside the research database."""

    def __init__(self, args, progress):
        scope = {
            "target": args.target,
            "port": args.port,
            "source": args.source or args.target,
            "ssh_config": str(args.ssh_config.resolve()) if args.ssh_config else None,
            "roots": sorted(args.root or []),
            "excludes": sorted(inventory_excludes(args)),
            "all_files": args.all_files,
            "include_winsxs": args.include_winsxs,
            "collector": hashlib.sha256(REMOTE_COLLECTOR.read_bytes()).hexdigest(),
        }
        key = hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest()
        self.folder = Path(str(Path(args.db).resolve()) + ".ssh-cache") / key
        self.path = self.folder / "cache.json"
        self.pending = self.folder / "pending.jsonl"
        self.source = args.source or args.target
        self.fresh = args.fresh
        self.progress = progress
        self.data = None

    def __enter__(self):
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = (self.folder / "lock").open("a+b")
        try:
            if os.name == "nt":
                import msvcrt

                if not self.lock.tell():
                    self.lock.write(b"\0")
                    self.lock.flush()
                self.lock.seek(0)
                msvcrt.locking(self.lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self.lock.close()
            raise RouletteError(
                "another SSH scan is using this checkpoint; wait for it to finish"
            ) from exc
        return self

    def __exit__(self, *exc):
        self.lock.close()

    def prepare(self):
        if self.fresh:
            self.path.unlink(missing_ok=True)
            self.pending.unlink(missing_ok=True)
            self.progress("Fresh scan requested; previous hash checkpoint discarded.")
        elif self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if (
                    not isinstance(data, dict)
                    or not isinstance(data.get("key"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", data["key"])
                    or not isinstance(data.get("entries"), list)
                ):
                    raise RouletteError("invalid checkpoint header")
                for entry in data["entries"]:
                    validate_checkpoint_entry(entry)
                self.data = data
            except (ValueError, RouletteError) as exc:
                self.progress(f"Ignoring invalid hash checkpoint: {exc}")
        self.capture()
        count = len(self.data["entries"]) if self.data else 0
        self.progress(
            f"Checkpoint: {self.folder}; {count:,} cached files available "
            "for revalidation."
        )
        return self.data

    def capture(self, prune=False):
        if not self.pending.exists():
            return
        try:
            header = None
            entries = {}
            finished = False
            with self.pending.open("rb") as stream:
                for line in stream:
                    # A killed process may leave half a JSON object or UTF-8 character.
                    if not line.endswith(b"\n"):
                        break
                    item = json.loads(line)
                    if not isinstance(item, dict):
                        raise RouletteError("invalid checkpoint stream")
                    if header is None:
                        metadata = validate_host(item, self.source)
                        key = item.get("resume_key")
                        if not isinstance(key, str) or not re.fullmatch(
                            r"[0-9a-f]{64}", key
                        ):
                            # Old collectors or unknown host identity cannot resume.
                            break
                        header = item
                        if self.data and self.data["key"] == key and not prune:
                            entries = {
                                entry["path"].casefold(): entry
                                for entry in self.data["entries"]
                            }
                    elif finished:
                        raise RouletteError("invalid checkpoint stream")
                    elif item.get("kind") in ("file", "non_pe"):
                        identity = None
                        if item["kind"] == "file":
                            record = validate_record(item.get("record"))
                            if (
                                record["source"] != self.source
                                or record.get("build") != metadata["full_build"]
                            ):
                                raise RouletteError(
                                    "checkpoint file belongs to a different "
                                    "source/build"
                                )
                            path = record["path"]
                            identity = {
                                field: record[field]
                                for field in ("sha256", "size", "machine")
                            }
                        else:
                            path = item.get("path")
                        entry = validate_checkpoint_entry(
                            {
                                "path": path,
                                "stamp": item.get("stamp"),
                                "identity": identity,
                            }
                        )
                        entries[path.casefold()] = entry
                    elif item.get("kind") == "summary":
                        finished = True
                    else:
                        raise RouletteError("unexpected checkpoint record")
            if header is not None:
                data = {"key": header["resume_key"], "entries": list(entries.values())}
                temporary = self.path.with_suffix(".tmp")
                with temporary.open("w", encoding="utf-8") as stream:
                    json.dump(data, stream, separators=(",", ":"))
                    stream.flush()
                    os.fsync(stream.fileno())
                temporary.replace(self.path)
                self.data = data
                self.progress(
                    f"Saved checkpoint for {len(entries):,} files; "
                    "unchanged files can be reused on restart."
                )
        except (ValueError, RouletteError) as exc:
            self.progress(f"Ignoring invalid interrupted stream: {exc}")
        # If writing fails or is interrupted, retain the journal for the next
        # invocation.
        self.pending.unlink(missing_ok=True)


def remote_payload(args, resume=None):
    source = single_line(required_text(args.source or args.target, "source"), "source")
    config = {
        "source": source,
        "roots": args.root or [],
        "excludes": inventory_excludes(args),
        "all_files": args.all_files,
        "extensions": sorted(EXTENSIONS),
        "include_winsxs": args.include_winsxs,
        "resume": resume,
        "verbose": args.verbose,
        "progress_interval": args.progress_interval,
        "machines": {str(key): value for key, value in MACHINES.items()},
    }
    for value in config["roots"] + config["excludes"]:
        required_text(value, "root/exclusion")
    encoded = base64.b64encode(
        gzip.compress(json.dumps(config).encode("utf-8"), mtime=0)
    ).decode("ascii")
    # Large checkpoints contain highly repetitive paths. Compress them for SSH
    # and bound input lines; the collector still receives the same JSON config.
    chunks = "\n".join(
        encoded[offset : offset + 4096] for offset in range(0, len(encoded), 4096)
    )
    unpack = (
        "$configCompressed = [IO.MemoryStream]::new("
        "[Convert]::FromBase64String($RouletteConfigBase64))\n"
        "$configExpanded = [IO.MemoryStream]::new()\n"
        "$configGzip = [IO.Compression.GZipStream]::new("
        "$configCompressed, [IO.Compression.CompressionMode]::Decompress)\n"
        "try {\n"
        "    $configGzip.CopyTo($configExpanded)\n"
        "    $RouletteConfigBase64 = "
        "[Convert]::ToBase64String($configExpanded.ToArray())\n"
        "} finally {\n"
        "    $configGzip.Dispose()\n"
        "    $configCompressed.Dispose()\n"
        "    $configExpanded.Dispose()\n"
        "}\n"
    )
    script = (
        "$RouletteConfigBase64 = @'\n"
        + chunks
        + "\n'@\n"
        + unpack
        + REMOTE_COLLECTOR.read_text(encoding="utf-8")
    ).encode("utf-8")
    return str(len(script)).encode("ascii") + b"\n" + script


def manifest_objects(path):
    with Path(path).open(encoding="utf-8-sig") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                if not isinstance(item, dict):
                    raise TypeError("expected an object")
            except (TypeError, ValueError) as exc:
                raise RouletteError(f"SSH inventory line {line_number}: {exc}") from exc
            yield item


def validate_host(item, source):
    if (
        item.get("kind") != "host"
        or item.get("protocol") not in (1, 2)
        or item.get("source") != source
    ):
        raise RouletteError("missing or incompatible SSH inventory header/source")
    metadata = item.get("metadata")
    if not isinstance(metadata, dict):
        raise RouletteError("SSH inventory is missing host metadata")
    for field in ("hostname", "caption", "version", "full_build", "architecture"):
        required_text(metadata.get(field), f"host {field}")
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:\.\d+)?", metadata["full_build"]):
        raise RouletteError("invalid Windows full_build")
    hotfixes = metadata.get("hotfixes")
    warnings = metadata.get("warnings")
    query = metadata.get("patch_query")
    if (
        not isinstance(hotfixes, list)
        or not isinstance(warnings, list)
        or any(not isinstance(warning, str) for warning in warnings)
        or not isinstance(query, dict)
        or query.get("status") not in ("ok", "error")
    ):
        raise RouletteError("invalid hotfix metadata")
    for hotfix in hotfixes:
        if not isinstance(hotfix, dict):
            raise RouletteError("invalid hotfix entry")
        required_text(hotfix.get("id"), "hotfix id")
    if query["status"] == "error" and not warnings:
        raise RouletteError(
            "failed hotfix query must be reported as a metadata warning"
        )
    timestamp = item.get("started_at")
    if (
        type(timestamp) not in (int, float)
        or not math.isfinite(timestamp)
        or not 0 <= timestamp <= 253402300799
    ):
        raise RouletteError("invalid inventory start time")
    return metadata


def validate_ssh_stream(path, source, progress=None, progress_interval=5):
    """Check a spooled SSH inventory end to end without touching the DB.

    Returns the host header, its metadata, the final summary, and the number
    of file records.
    """
    header = summary = None
    count = 0
    last_progress = time.monotonic()
    for item in manifest_objects(path):
        if header is None:
            metadata = validate_host(item, source)
            header = item
        elif summary is not None:
            raise RouletteError("unexpected data after SSH inventory summary")
        elif item.get("kind") == "file":
            record = validate_record(item.get("record"))
            if (
                record["source"] != source
                or record.get("build") != metadata["full_build"]
            ):
                raise RouletteError(
                    "inventory file does not match the host source/build"
                )
            if record.get("observed_at", -1) < header["started_at"]:
                raise RouletteError("inventory file has an invalid observation time")
            count += 1
            if progress and time.monotonic() - last_progress >= progress_interval:
                progress(f"Validated {count:,} file records...")
                last_progress = time.monotonic()
        elif item.get("kind") == "summary":
            summary = item
        elif item.get("kind") == "non_pe" and header.get("protocol") == 2:
            validate_checkpoint_entry(
                {"path": item.get("path"), "stamp": item.get("stamp"), "identity": None}
            )
        else:
            raise RouletteError("unexpected record in SSH inventory")
    if header is None or summary is None:
        raise RouletteError(
            "SSH inventory is incomplete: host header and final summary are required"
        )
    for field in (
        "pe_files",
        "files_considered",
        "errors",
        "ignored_non_pe",
        "links_skipped",
    ):
        if type(summary.get(field)) is not int or summary[field] < 0:
            raise RouletteError(f"invalid SSH inventory summary: {field}")
    if summary["pe_files"] != count:
        raise RouletteError("SSH inventory record count does not match summary")
    completed = summary.get("completed_at")
    if (
        type(completed) not in (int, float)
        or not math.isfinite(completed)
        or not header["started_at"] <= completed <= 253402300799
    ):
        raise RouletteError("invalid inventory completion time")
    return header, metadata, summary, count


def import_ssh_inventory(
    store, path, source, target, exit_code, progress=None, progress_interval=5
):
    """Validate and import one SSH inventory stream in a single transaction.

    A complete envelope is required; a truncated or failed SSH stream cannot
    change the DB.
    """
    if progress:
        progress("Validating the received inventory...")
    header, metadata, summary, count = validate_ssh_stream(
        path, source, progress, progress_interval
    )
    completed = summary["completed_at"]
    partial = bool(summary["errors"] or metadata["warnings"])
    if exit_code != (3 if partial else 0):
        raise RouletteError("SSH exit status does not match inventory completeness")
    run_id = str(uuid.uuid4())
    matchers = store.matchers()
    components = set()
    if progress:
        progress(f"Importing {count:,} file records into SQLite...")
    imported = 0
    last_progress = time.monotonic()
    with store.transaction():
        store.db.execute(
            "INSERT INTO inventory_runs VALUES (?,?,?,?,?,?,?,?)",
            (
                run_id,
                source,
                target,
                header["started_at"],
                completed,
                "partial" if partial else "complete",
                json.dumps(metadata),
                json.dumps(summary),
            ),
        )
        # Second pass streams the spool file, keeping memory bounded for large
        # Windows trees.
        for item in manifest_objects(path):
            if item.get("kind") == "file":
                record = validate_record(item["record"])
                if record["observed_at"] > completed:
                    raise RouletteError(
                        "file observation is after inventory completion"
                    )
                components.add(store.add_record(record, matchers, run_id=run_id))
                imported += 1
                if progress and time.monotonic() - last_progress >= progress_interval:
                    progress(
                        f"Imported {imported:,}/{count:,} file records "
                        "(transaction not yet committed)..."
                    )
                    last_progress = time.monotonic()
    return {
        "run_id": run_id,
        "source": source,
        "target": target,
        "status": "partial" if partial else "complete",
        "hostname": metadata["hostname"],
        "caption": metadata["caption"],
        "full_build": metadata["full_build"],
        "display_version": metadata.get("display_version"),
        "architecture": metadata["architecture"],
        "hotfix_count": len(metadata["hotfixes"]),
        "patch_query": metadata["patch_query"],
        "warnings": metadata["warnings"],
        "records_imported": count,
        "components_observed": len(components),
        "summary": summary,
    }


def inventory_ssh_command(args, store):
    started = time.monotonic()

    def progress(message):
        print(
            f"[SSH +{time.monotonic() - started:.0f}s] {message}",
            file=sys.stderr,
            flush=True,
        )

    with SSHCheckpoint(args, progress) as checkpoint:
        checkpoint.prepare()
        completed = False
        try:
            result = collect_ssh_inventory(args, store, checkpoint, progress)
            completed = True
            return result
        finally:
            try:
                checkpoint.capture(prune=completed)
            except OSError as exc:
                progress(
                    f"Could not compact checkpoint: {exc}; "
                    f"raw stream retained at {checkpoint.pending}"
                )


def collection_progress(manifest_path, progress):
    """Build the periodic status report for a running collector.

    The report shows how much inventory has been spooled and how long ago the
    spool last grew.
    """
    state = {"received": 0, "changed": time.monotonic()}

    def report():
        size = manifest_path.stat().st_size
        if size != state["received"]:
            state.update(received=size, changed=time.monotonic())
        if size:
            progress(
                f"SSH still running; {size:,} bytes received; "
                f"{time.monotonic() - state['changed']:.0f}s since "
                "inventory data last changed."
            )
        else:
            progress(
                "No inventory data received yet; waiting for "
                "SSH/PowerShell/Windows metadata. "
                "The latest Windows message shows the current stage."
            )

    return report


def collect_ssh_inventory(args, store, checkpoint, progress):
    ssh_command(args)
    payload = remote_payload(args, checkpoint.data)
    source = args.source or args.target
    progress(f"Connecting to {args.target}; source={source}; timeout={args.timeout}s.")
    progress("Roots: " + ", ".join(args.root or [r"%WINDIR%"]))
    if inventory_excludes(args):
        progress("Excluding: " + ", ".join(inventory_excludes(args)))
    progress(
        "Waiting for SSH authentication and the Windows collector; "
        "watch for SSH prompts below."
    )
    # Local private temp files avoid pipe deadlocks and keep large inventories
    # out of memory.
    with tempfile.TemporaryDirectory(prefix="roulette-ssh-") as folder:
        script_path = Path(folder) / "collector.ps1"
        manifest_path = checkpoint.pending
        deadline = time.monotonic() + args.timeout
        try:
            with (
                ssh_transport(args, payload, script_path, progress, deadline) as (
                    command,
                    input_path,
                ),
                input_path.open("rb") as stdin,
                manifest_path.open("wb") as stdout,
            ):
                process = subprocess.Popen(command, stdin=stdin, stdout=stdout)
                returncode = wait_with_progress(
                    process,
                    command,
                    args,
                    deadline,
                    collection_progress(manifest_path, progress),
                )
        except FileNotFoundError as exc:
            raise RouletteError(
                "required OpenSSH client ('ssh' or 'scp') was not found on PATH"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise RouletteError(
                f"SSH inventory timed out after {args.timeout}s; "
                "no inventory was imported"
            ) from exc
        if returncode not in (0, 3):
            raise RouletteError(
                f"SSH collector exited with code {returncode}; "
                "no inventory was imported (see SSH stderr)"
            )
        progress(
            f"Remote collection finished (exit {returncode}); "
            f"received {manifest_path.stat().st_size:,} bytes."
        )
        summary = import_ssh_inventory(
            store,
            manifest_path,
            source,
            args.target,
            returncode,
            progress=progress,
            progress_interval=args.progress_interval,
        )
    counts = summary["summary"]
    progress(
        f"Finished: {summary['status']}; {summary['records_imported']:,} file "
        f"records, {summary['components_observed']:,} components, "
        f"{counts['errors']:,} scan errors."
    )
    progress(
        f"Reused {counts.get('files_reused', 0):,} unchanged files; hashed "
        f"{counts.get('files_hashed', summary['records_imported']):,} PE files."
    )
    emit(summary)
    return returncode


def positive_seconds(value):
    try:
        result = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "must be a positive integer number of seconds"
        ) from exc
    if not 1 <= result <= 31536000:
        raise argparse.ArgumentTypeError("must be between 1 and 31536000 seconds")
    return result


def read_ranking(path):
    """Read SiftRank's JSON results in rank order.

    Component IDs come from the original documents, not model-written names.
    """
    rows = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(rows, list):
        raise RouletteError("ranking must be a SiftRank JSON array")
    ordered = []
    ids, ranks = set(), set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("document"), dict):
            raise RouletteError(
                "ranking entries require original JSON documents; "
                "use rank-export and SiftRank JSON input"
            )
        document, rank = row["document"], row.get("rank")
        if document.get("ranking_schema") != RANKING_SCHEMA:
            raise RouletteError("ranking document was not produced by rank-export")
        key = required_text(document.get("id"), "ranked component id")
        if type(rank) is not int or rank < 1 or rank in ranks or key in ids:
            raise RouletteError("ranking IDs and positive integer ranks must be unique")
        ids.add(key)
        ranks.add(rank)
        ordered.append((rank, key))
    return [key for rank, key in sorted(ordered)]


GOAL_FOCUS = {
    "lpe": (
        "Local privilege boundary: operations that a standard user, or a "
        "lower-integrity or sandboxed caller, can cause this component to perform "
        "with higher authority. Use a dedicated low-privileged test account as the "
        "caller and record its actual token."
    ),
    "rce": (
        "Remotely reachable input: data that arrives over the network or from "
        "another host and that this component parses, stores, or acts on. Establish "
        "reachability from the implementation before treating it as remote."
    ),
    "lateral": (
        "Authenticated remote management: operations that a valid but limited "
        "remote identity can invoke, and whether the resulting action runs with "
        "more authority or on more objects than that identity holds."
    ),
}


def goal_slug(key):
    """Return a filesystem-safe directory/file name.

    A short digest keeps rewritten IDs distinct.
    """
    slug = re.sub(r"[^a-z0-9_.-]+", "-", key.casefold()).strip("-.") or "component"
    return (
        slug
        if slug == key
        else f"{slug}-{hashlib.sha256(key.encode()).hexdigest()[:8]}"
    )


def goal_text(value):
    """Keep an inventory string on one line and out of Markdown table/code syntax.

    Inventory strings are data, never markup or instructions.
    """
    return re.sub(f"[{CONTROL_CLASS}`|]+", " ", str(value)).strip() or "(none)"


def staged_copy(path):
    folded = path.casefold().replace("/", "\\")
    return "\\softwaredistribution\\" in folded or "\\winsxs\\" in folded


def goal_source(detail, key, source):
    """Choose the inventory source a goal describes, validating an explicit one."""
    sources = sorted(
        {
            loc["source"]
            for artifact in detail["artifacts"]
            for loc in artifact["locations"]
        }
    )
    if not sources:
        raise RouletteError(
            f"{key} has no recorded binary locations; "
            "inventory it before generating a goal"
        )
    if source is None:
        if len(sources) > 1:
            raise RouletteError(
                f"{key} was observed on several sources ({', '.join(sources)}); "
                "choose one with --source"
            )
        return sources[0]
    if source not in sources:
        raise RouletteError(f"{key} has no recorded locations from source {source}")
    return source


def goal_rows(detail, source):
    """List (staged, path, artifact) locations on one source, installed first."""
    return sorted(
        (
            (staged_copy(loc["path"]), loc["path"], artifact)
            for artifact in detail["artifacts"]
            for loc in artifact["locations"]
            if loc["source"] == source
        ),
        key=lambda row: row[:2],
    )


def goal_artifacts(rows, command, key):
    """Render the Markdown table of recorded binaries and its caveats."""
    installed = sum(not staged for staged, _, _ in rows)
    table = [
        "| Path | Arch | Size | SHA-256 | Copy |",
        "| --- | --- | --- | --- | --- |",
    ]
    for staged, path, artifact in rows[:GOAL_ROW_LIMIT]:
        copy = "staged or component-store" if staged else "installed path"
        table.append(
            f"| `{goal_text(path)}` | {goal_text(artifact['machine'])} | "
            f"{artifact['size']} | `{artifact['sha256']}` | {copy} |"
        )
    notes = [f"{len(rows)} recorded locations, {installed} at installed paths."]
    if len(rows) > GOAL_ROW_LIMIT:
        notes.append(
            f"Only the first {GOAL_ROW_LIMIT} are listed; "
            f"`{command} show {shlex.quote(key)}` prints all of them."
        )
    if installed < len(rows):
        notes.append(
            "Copies under SoftwareDistribution or WinSxS are update payloads or "
            "component-store versions and may belong to a different build than the "
            "running system. Analyze the installed copies first and treat the others "
            "as separate versions."
        )
    machines = sorted({artifact["machine"] for _, _, artifact in rows})
    if len(machines) > 1:
        notes.append(
            f"Architectures present: {', '.join(machines)}. Establish which one the "
            "relevant process actually loads before drawing conclusions from another."
        )
    notes.append(
        "Hashes identify exact bytes at inventory time. "
        "Files may have changed or been removed since."
    )
    return "\n".join(table), " ".join(notes)


def goal_host(store, source, rows, work):
    """Describe the inventoried host and how to fetch its binaries."""
    runs = store.inventory_runs(source=source)
    if not runs:
        host = (
            f"- No host snapshot is recorded for `{goal_text(source)}` (local or "
            "imported inventory). Establish the OS build, patch state, and host "
            "identity yourself before analysis."
        )
        fetch = (
            "The paths are observations from that source and may not be reachable "
            "from this machine. Obtain each binary you analyze, place it in "
            f"`{work}/binaries/`, and verify its SHA-256 against the table before "
            "importing it into Ghidra."
        )
        return host, fetch
    run, meta = runs[0], runs[0]["metadata"]
    hotfixes = ", ".join(
        f"{goal_text(h.get('id'))} ({goal_text(h.get('installed_on'))})"
        for h in meta.get("hotfixes", [])
    )
    patch_status = goal_text(meta.get("patch_query", {}).get("status"))
    reboot_pending = meta.get("servicing_reboot_pending")
    host = [
        (
            f"- SSH target: `{goal_text(run['target'])}`; "
            f"hostname {goal_text(meta.get('hostname'))}"
        ),
        (
            f"- OS: {goal_text(meta.get('caption'))} "
            f"{goal_text(meta.get('display_version') or '')}, "
            f"build {goal_text(meta.get('full_build'))}, "
            f"{goal_text(meta.get('architecture'))}"
        ),
        (
            f"- Reported hotfixes ({patch_status}; CBS-reported only, not a "
            f"complete update history): {hotfixes or 'none reported'}"
        ),
        (
            f"- Last boot: {goal_text(meta.get('last_boot_time'))}; "
            f"servicing reboot pending: {goal_text(reboot_pending)}"
        ),
        (
            f"- Inventory run `{run['id']}`, status {run['status']}, "
            f"completed {run['completed_at']}"
        ),
    ]
    if reboot_pending:
        host.append(
            "- A reboot was pending at inventory time, so files on disk may be newer "
            "than the modules loaded in running processes. Check loaded-module "
            "versions before attributing behavior to a file."
        )
    example = rows[0][1].replace("\\", "/")
    name = example.rsplit("/", 1)[-1]
    binaries = work + "/binaries/"
    fetch = (
        "The paths are on the lab host, not this machine. Copy each binary you "
        f"analyze into `{work}/binaries/` and verify its SHA-256 against the table "
        "before importing it into Ghidra. A mismatch means the file changed after "
        "inventory: record the new hash and say so. For example:\n\n"
        f"    scp {shlex.quote(run['target'] + ':' + example)} "
        f"{shlex.quote(binaries)}\n"
        f"    sha256sum {shlex.quote(binaries + name)}"
    )
    return "\n".join(host), fetch


def goal_angles(detail):
    """Return the focus angles and the triage instruction for a component."""
    focus = [GOAL_FOCUS[tag] for tag in sorted(detail["focus"])]
    if focus:
        focus_block = (
            "The catalog suggests these angles for this component. They are "
            "hypotheses to test, not established properties:\n\n"
            + "\n".join(f"- {line}" for line in focus)
        )
    else:
        focus_block = (
            "This component has no focus tags. Decide from the implementation which "
            "trust boundaries, if any, it sits on before choosing an angle."
        )
    if detail["origin"] == "catalog":
        triage = (
            "This is a catalog component: a named subsystem matched by filename. "
            "Filename matching does not verify the publisher or that the feature is "
            "enabled on this host. Confirm that the service, provider, or interface "
            "is registered and reachable here before investing in a candidate."
        )
    else:
        triage = (
            "This is an uncatalogued binary grouped only by filename; nothing about "
            "its role has been classified. Spend the first bounded effort on triage: "
            "what loads it, in which process and under which identity, and which "
            "interfaces or inputs it exposes across a privilege or trust boundary. "
            "If it exposes none, say so with evidence and close it with `skip` "
            "rather than forcing a candidate."
        )
    return focus_block, triage


def goal_lab_notes(db_path, lab_notes):
    """Point at the lab notes file by path; its contents are never copied."""
    if lab_notes is None:
        default_notes = Path(db_path).resolve().with_name("info.md")
        lab_notes = default_notes if default_notes.is_file() else None
    if lab_notes is None:
        return (
            "- No lab notes file was recorded. Ask before creating accounts, "
            "installing software, or changing configuration on the host."
        )
    return (
        "- Lab access details and what the lab owner permits on this host: read "
        f"`{goal_text(Path(lab_notes).resolve())}` first. "
        "Its contents are not copied here."
    )


def goal_lease(detail, key, command, work):
    """Return reservation instructions and whether a live lease was included."""
    live = detail["status"] == "in_progress" and not detail["lease_expired"]
    if not live:
        text = (
            "This component had no live Windows Roulette reservation when this goal "
            f"was generated (status: {detail['status']}). Do not mark it done, "
            "skipped, or released. Write REPORT.md and tell me the outcome so I can "
            "record it."
        )
        return text, False
    quoted = shlex.quote(key)
    token = shlex.quote(detail["lease_token"])
    report = shlex.quote(work + "/REPORT.md")
    text = (
        "This component is reserved in Windows Roulette for worker "
        f"`{goal_text(detail['worker'])}` until {detail['lease_until']}. "
        "The coordinator owns the reservation.\n\n"
        "Extend it before it expires while work continues. If the reservation is "
        "lost, stop, record the state, and tell me; do not close it with a stale "
        "token:\n\n"
        f"    {command} heartbeat {quoted} --token {token} --lease-seconds 86400\n\n"
        "Close it with exactly one of the following when the work ends, after "
        "REPORT.md is written. Done means the chosen scope for this component was "
        "completed, whether or not anything was found; it is not a claim that the "
        "component is secure:\n\n"
        f"    {command} done {quoted} --token {token} --report {report} "
        '--note "<scope covered and outcome>"\n'
        f"    {command} release {quoted} --token {token} "
        '--note "<why it is unfinished and what remains>"\n'
        f"    {command} skip {quoted} --token {token} "
        '--note "<why it is outside this project\'s scope>"\n\n'
        "Use release, not done, if the deadline or a blocker ends work before the "
        "scope is covered."
    )
    return text, True


def build_goal(
    store,
    key,
    db_path,
    source=None,
    hours=72,
    template=GOAL_TEMPLATE,
    research_dir="research",
    lab_notes=None,
):
    """Render the per-component research goal. Reads the queue; never changes it."""
    detail = store.details(key)
    source = goal_source(detail, key, source)
    rows = goal_rows(detail, source)
    command = (
        f"{shlex.quote(Path(sys.executable).name)} "
        f"{shlex.quote(str(Path(__file__).resolve()))} "
        f"--db {shlex.quote(str(Path(db_path).resolve()))}"
    )
    work = f"{research_dir.rstrip('/')}/{goal_slug(key)}"
    artifact_table, artifact_note = goal_artifacts(rows, command, key)
    host_block, fetch_block = goal_host(store, source, rows, work)
    focus_block, triage_block = goal_angles(detail)
    lease_block, live = goal_lease(detail, key, command, work)
    now = datetime.now(UTC).replace(microsecond=0)
    values = {
        "component_id": goal_text(key),
        "component_name": goal_text(detail["name"]),
        "family": goal_text(detail["family"]),
        "origin": goal_text(detail["origin"]),
        "description": goal_text(detail["description"]),
        "focus_text": ", ".join(sorted(detail["focus"])) or "none (unclassified)",
        "triage_block": triage_block,
        "source": goal_text(source),
        "host_block": host_block,
        "artifact_table": artifact_table,
        "artifact_note": artifact_note,
        "fetch_block": fetch_block,
        "research_dir": work,
        "hours": hours,
        "started": now.isoformat(),
        "deadline": (now + timedelta(hours=hours)).isoformat(),
        "lab_notes_line": goal_lab_notes(db_path, lab_notes),
        "focus_block": focus_block,
        "lease_block": lease_block,
    }
    try:
        text = string.Template(Path(template).read_text(encoding="utf-8")).substitute(
            values
        )
    except KeyError as exc:
        raise RouletteError(
            f"goal template uses an unknown placeholder: {exc.args[0]}"
        ) from exc
    except ValueError as exc:
        raise RouletteError(
            "goal template has an invalid placeholder "
            f"(write a literal dollar sign as $$): {exc}"
        ) from exc
    return text, {
        "component_id": key,
        "source": source,
        "research_dir": work,
        "locations_listed": min(len(rows), GOAL_ROW_LIMIT),
        "locations_total": len(rows),
        "reservation_included": live,
        "deadline": values["deadline"],
    }


def write_goal(store, args, key, output, overwrite):
    text, summary = build_goal(
        store,
        key,
        args.db,
        source=args.source,
        hours=args.hours,
        template=args.template,
        research_dir=args.research_dir,
        lab_notes=args.lab_notes,
    )
    path = Path(output) if output else Path("goals") / f"{goal_slug(key)}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open(
            "w" if overwrite else "x", encoding="utf-8", newline="\n"
        ) as stream:
            stream.write(text)
    except FileExistsError as exc:
        raise RouletteError(
            f"goal file already exists: {path}; pass --force to replace it"
        ) from exc
    summary["output"] = str(path)
    return summary


def goal_options(command):
    command.add_argument(
        "--hours",
        type=int,
        choices=range(1, 721),
        metavar="HOURS",
        default=72,
        help="research window written into the goal (default: 72)",
    )
    command.add_argument(
        "--template",
        type=Path,
        default=GOAL_TEMPLATE,
        help="goal template (default: goal.tmpl.md)",
    )
    command.add_argument(
        "--research-dir",
        default="research",
        help="parent of the per-component output directory",
    )
    command.add_argument(
        "--lab-notes",
        type=Path,
        help="lab access notes to reference by path; defaults to info.md beside the DB",
    )


def add_local_inventory_commands(subs):
    init = subs.add_parser(
        "init",
        help="create a database and merge catalog metadata without resetting progress",
    )
    init.add_argument("--catalog", type=Path, default=CATALOG)
    inventory = subs.add_parser(
        "inventory",
        help="discover PE binaries in Windows directories or mounted images",
    )
    inventory.add_argument(
        "--root",
        type=Path,
        action="append",
        help="directory; repeat for multiple roots; defaults to WINDIR on Windows",
    )
    inventory.add_argument(
        "--source",
        default=socket.gethostname(),
        help="stable label for the host/image these paths belong to",
    )
    inventory.add_argument(
        "--build",
        help="OS build/image label; defaults to platform.platform() only on Windows",
    )
    inventory.add_argument(
        "--all-files",
        action="store_true",
        help="check all file extensions for PE headers",
    )
    inventory.add_argument(
        "--include-winsxs",
        action="store_true",
        help="also scan the WinSxS component store (excluded by default)",
    )
    inventory.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="case-insensitive glob relative to each root; repeatable",
    )
    inventory.add_argument(
        "--output",
        type=Path,
        help="write portable JSONL inventory; does not open or modify the DB",
    )


def add_ssh_inventory_commands(subs):
    remote = subs.add_parser(
        "inventory-ssh",
        help="collect Windows version, patches, and PE inventory over SSH into this DB",
    )
    remote.add_argument("target", help="user@host or an SSH config alias")
    remote.add_argument("--source", help="stable inventory label; defaults to target")
    remote.add_argument(
        "--root",
        action="append",
        help="Windows directory; repeatable; defaults to remote WINDIR",
    )
    remote.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="case-insensitive wildcard relative to each root",
    )
    remote.add_argument("--all-files", action="store_true")
    remote.add_argument(
        "--include-winsxs",
        action="store_true",
        help="also scan the WinSxS component store (excluded by default)",
    )
    remote.add_argument(
        "--fresh",
        action="store_true",
        help="discard this scan's checkpoint and hash all files again",
    )
    remote.add_argument(
        "--identity",
        type=Path,
        help="SSH private key; otherwise use normal SSH authentication",
    )
    remote.add_argument(
        "--ssh-config", type=Path, help="explicit OpenSSH config file (-F)"
    )
    remote.add_argument(
        "--port", type=int, help="SSH port; otherwise use SSH config/default 22"
    )
    remote.add_argument(
        "--batch",
        action="store_true",
        help="disable interactive authentication prompts",
    )
    remote.add_argument(
        "--verbose",
        action="store_true",
        help="log each directory and scanned file to stderr",
    )
    remote.add_argument(
        "--progress-interval",
        type=positive_seconds,
        default=5,
        help=(
            "seconds between progress updates (default: 5); "
            "stage changes are always shown"
        ),
    )
    remote.add_argument("--connect-timeout", type=positive_seconds, default=10)
    remote.add_argument(
        "--timeout",
        type=positive_seconds,
        default=7200,
        help="total SSH collection timeout in seconds",
    )
    subs.add_parser(
        "sources", help="latest Windows version and patch summary for each SSH source"
    )
    runs = subs.add_parser(
        "runs", help="inventory run history, including Windows version and hotfixes"
    )
    runs.add_argument("--source")
    run = subs.add_parser(
        "run", help="show metadata, patch list, and summary for an inventory run"
    )
    run.add_argument("id")


def add_queue_commands(subs):
    pick = subs.add_parser(
        "pick", help="atomically reserve a random unfinished component"
    )
    pick.add_argument("--worker", default=f"{socket.gethostname()}:{os.getpid()}")
    pick.add_argument("--lease-seconds", type=positive_seconds, default=86400)
    selection = pick.add_mutually_exclusive_group()
    selection.add_argument(
        "--strategy", choices=("balanced", "uniform"), default="balanced"
    )
    selection.add_argument(
        "--ranking",
        type=Path,
        help="reserve the highest-ranked eligible component from SiftRank JSON results",
    )
    pick.add_argument("--family")
    pick.add_argument("--focus", choices=sorted(FOCUSES))
    pick.add_argument(
        "--inventoried-only",
        action="store_true",
        help="require at least one recorded artifact",
    )
    pick.add_argument(
        "--source", help="require a recorded path from this inventory source"
    )
    pick.add_argument(
        "--goal",
        nargs="?",
        const="",
        metavar="PATH",
        help=(
            "also write a research goal Markdown file for the reserved component "
            "(default: goals/<id>.md)"
        ),
    )
    goal_options(pick)
    for action in ("done", "skip", "release", "heartbeat"):
        command = subs.add_parser(
            action,
            help={
                "done": "mark the reserved component done across all versions",
                "skip": "exclude a component without counting it as done",
                "release": "return a reservation to the queue",
                "heartbeat": "extend a current reservation",
            }[action],
        )
        command.add_argument("id")
        command.add_argument(
            "--token", required=True, help="lease_token returned by pick"
        )
        command.add_argument("--note", default="")
        if action == "done":
            command.add_argument(
                "--report", help="report path/URI; recorded as text, never executed"
            )
        if action == "heartbeat":
            command.add_argument(
                "--lease-seconds", type=positive_seconds, default=86400
            )
    reopen = subs.add_parser(
        "reopen", help="explicitly return a done or skipped component to pending"
    )
    reopen.add_argument("id")
    reopen.add_argument("--note", required=True)
    ls = subs.add_parser("list", help="list components and progress")
    ls.add_argument("--status", choices=STATES)
    ls.add_argument("--family")
    for action in ("show", "history"):
        sub = subs.add_parser(action)
        sub.add_argument("id")
    subs.add_parser("stats", help="coverage and progress by family")


def add_output_commands(subs):
    goal = subs.add_parser(
        "goal",
        help="write a research goal Markdown file for a component; does not reserve it",
    )
    goal.add_argument("id")
    goal.add_argument(
        "--output", type=Path, help="Markdown file to write (default: goals/<id>.md)"
    )
    goal.add_argument(
        "--source", help="inventory source whose host and paths the goal describes"
    )
    goal.add_argument(
        "--force", action="store_true", help="replace an existing goal file"
    )
    goal_options(goal)
    export = subs.add_parser("export", help="export all observations as portable JSONL")
    export.add_argument("path", type=Path)
    rank_export = subs.add_parser(
        "rank-export",
        help="export eligible inventoried components as a SiftRank JSON array",
    )
    rank_export.add_argument(
        "path",
        type=Path,
        help="new JSON output file; existing files are not overwritten",
    )
    rank_export.add_argument(
        "--source", help="include only evidence from this inventory source"
    )
    rank_export.add_argument("--family")
    rank_export.add_argument("--focus", choices=sorted(FOCUSES))
    rank_export.add_argument(
        "--catalog-only",
        action="store_true",
        help="start with named catalog components; omit discovered binary groups",
    )


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "--db",
        default="roulette.sqlite3",
        help="SQLite database (default: roulette.sqlite3)",
    )
    subs = cli.add_subparsers(dest="command", required=True)
    add_local_inventory_commands(subs)
    add_ssh_inventory_commands(subs)
    imp = subs.add_parser("import", help="transactionally import a JSONL inventory")
    imp.add_argument("path", type=Path)
    add_queue_commands(subs)
    add_output_commands(subs)
    return cli


def inventory_command(args, store):
    roots = args.root
    if not roots:
        if os.name != "nt":
            raise RouletteError(
                "--root is required outside Windows "
                "(use a mounted image or import JSONL)"
            )
        if struct.calcsize("P") != 8:
            raise RouletteError(
                "use 64-bit Python on Windows to avoid System32 filesystem redirection"
            )
        roots = [Path(os.environ.get("WINDIR", r"C:\Windows"))]
    if os.name == "nt" and struct.calcsize("P") != 8:
        raise RouletteError(
            "use 64-bit Python on Windows to inventory the native system directories"
        )
    # Validate every argument before producing partial output.
    roots = [scan_root(root, args.include_winsxs) for root in roots]
    single_line(required_text(args.source, "source"), "source")
    build = (
        args.build
        if args.build is not None
        else (platform.platform() if os.name == "nt" else "")
    )
    single_line(build, "build")
    summary = {
        "source": args.source,
        "build": build,
        "roots": [str(root) for root in roots],
        "excludes": inventory_excludes(args),
        "all_files": args.all_files,
    }
    records = scan(
        roots,
        args.source,
        build,
        args.all_files,
        inventory_excludes(args),
        summary,
        args.include_winsxs,
    )
    if args.output:
        # Refuse to clobber a previous manifest.
        with args.output.open("x", encoding="utf-8", newline="\n") as stream:
            for record in records:
                stream.write(json.dumps(record, ensure_ascii=False) + "\n")
        summary["output"] = str(args.output)
    else:
        matchers = store.matchers()
        batch = []
        components = set()

        def flush():
            with store.transaction():
                for record in batch:
                    components.add(store.add_record(record, matchers))
            batch.clear()

        for record in records:
            batch.append(record)
            if len(batch) >= 100:
                flush()
        if batch:
            flush()
        summary["components_observed"] = len(components)
    emit(summary)
    return 3 if summary["errors"] else 0


def pick_command(args, store):
    ranking = read_ranking(args.ranking) if args.ranking else None
    result = store.pick(
        args.worker,
        args.lease_seconds,
        args.strategy,
        args.family,
        args.focus,
        args.inventoried_only,
        args.source,
        ranking=ranking,
    )
    if result is None:
        emit({"job": None, "reason": "no eligible pending components"})
        return 2
    if args.goal is not None:
        # The reservation already exists; never lose its token because the goal
        # could not be written. A fresh reservation invalidates any earlier goal
        # for this component, so replace it.
        try:
            result["goal"] = write_goal(
                store, args, result["id"], args.goal, overwrite=True
            )
        except (RouletteError, OSError) as exc:
            result["goal_error"] = str(exc)
            emit(result)
            return 1
    emit(result)
    return 0


def rank_export_command(args, store):
    count = 0
    with args.path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write("[\n")
        for candidate in store.ranking_candidates(
            args.source, args.family, args.focus, args.catalog_only
        ):
            if count:
                stream.write(",\n")
            stream.write(json.dumps(candidate, ensure_ascii=False, indent=2))
            count += 1
        stream.write("\n]\n")
    emit(
        {
            "output": str(args.path),
            "candidates_exported": count,
            "source": args.source,
            "catalog_only": args.catalog_only,
            "evidence_level": "inventory metadata; research prioritization only",
        }
    )
    return 0


def export_command(args, store):
    count = 0
    with args.path.open("x", encoding="utf-8", newline="\n") as stream:
        rows = store.db.execute(
            """SELECT l.*,a.size,a.machine FROM locations l
            JOIN artifacts a USING(sha256)
            ORDER BY l.component_id,l.source,l.path"""
        )
        for row in rows:
            record = dict(row)
            record.pop("component_id")
            record.pop("inventory_run_id")
            record["name"] = record["path"].replace("\\", "/").rsplit("/", 1)[-1]
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")
            count += 1
    emit({"output": str(args.path), "records_exported": count})
    return 0


def main(argv=None):
    args = parser().parse_args(argv)
    store = None
    try:
        if args.command == "inventory" and args.output:
            return inventory_command(args, None)
        if args.command == "init":
            entries = validate_catalog(
                json.loads(args.catalog.read_text(encoding="utf-8-sig"))
            )
            store = Store(args.db, create=True)
            emit(
                {
                    "database": str(Path(args.db).absolute()),
                    "catalog_components": store.seed(entries),
                }
            )
            return 0
        store = Store(args.db)
        if args.command == "inventory":
            return inventory_command(args, store)
        if args.command == "inventory-ssh":
            return inventory_ssh_command(args, store)
        if args.command == "pick":
            return pick_command(args, store)
        if args.command == "rank-export":
            return rank_export_command(args, store)
        if args.command == "export":
            return export_command(args, store)
        if args.command == "import":
            emit(import_jsonl(store, args.path))
        elif args.command in ("done", "skip", "release", "heartbeat"):
            emit(
                store.finish(
                    args.id,
                    args.token,
                    args.command,
                    args.note,
                    getattr(args, "report", None),
                    getattr(args, "lease_seconds", 86400),
                )
            )
        elif args.command == "reopen":
            emit(store.reopen(args.id, args.note))
        elif args.command == "list":
            emit(store.list_components(args.status, args.family))
        elif args.command == "show":
            emit(store.details(args.id))
        elif args.command == "history":
            emit(store.history(args.id))
        elif args.command == "stats":
            emit(store.stats())
        elif args.command == "goal":
            emit(write_goal(store, args, args.id, args.output, overwrite=args.force))
        elif args.command == "sources":
            emit(store.sources())
        elif args.command == "runs":
            emit(store.inventory_runs(source=args.source))
        elif args.command == "run":
            emit(store.inventory_runs(run_id=args.id)[0])
        return 0
    except (RouletteError, OSError, ValueError, sqlite3.Error) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        if args.command == "inventory-ssh":
            message = (
                "interrupted; unfinished SSH inventory was not imported; "
                "restart checkpoints retained"
            )
        else:
            message = "interrupted; completed inventory batches are retained"
        print(json.dumps({"error": message}), file=sys.stderr)
        return 130
    finally:
        if store is not None:
            store.close()


if __name__ == "__main__":
    sys.exit(main())
