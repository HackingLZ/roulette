import concurrent.futures
import hashlib
import json
import os
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import roulette

SCRIPT = Path(roulette.__file__).resolve()


def component(key, family="test", patterns=None, focus=None):
    return {
        "id": key,
        "name": key.title(),
        "family": family,
        "description": "Test component",
        "patterns": patterns or [],
        "focus": focus or [],
    }


def record(name="sample.dll", content=b"v1", source="lab", path=None):
    return {
        "name": name,
        "path": path or f"C:\\Windows\\System32\\{name}",
        "source": source,
        "sha256": hashlib.sha256(content).hexdigest(),
        "size": len(content),
        "machine": "x64",
        "build": "test-build",
        "observed_at": time.time(),
    }


def write_pe(path, payload=b"test", machine=0x8664):
    # Small structural PE fixture; it is never loaded or executed.
    data = bytearray(64)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 64)
    data.extend(b"PE\0\0" + struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 0, 0))
    data.extend(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return data


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "test.sqlite3"
        self.store = roulette.Store(self.path, create=True)
        self.addCleanup(lambda: self.store.close())

    def add(self, value):
        with self.store.transaction():
            return self.store.add_record(value, self.store.matchers())

    def test_completed_component_stays_done_across_new_hashes_and_catalog_reseed(self):
        entries = [component("sample", patterns=["sample.dll"])]
        self.store.seed(entries)
        self.add(record())
        job = self.store.pick("worker", 3600)
        self.store.finish(
            job["id"], job["lease_token"], "done", "Reviewed", "reports/sample.md"
        )
        self.add(record(content=b"version two"))
        self.store.seed(entries)
        self.assertIsNone(self.store.pick("worker", 3600))
        details = self.store.details("sample")
        self.assertEqual(details["status"], "done")
        self.assertEqual(details["report"], "reports/sample.md")
        self.assertEqual(len(details["artifacts"]), 2)
        self.assertEqual(sum(len(a["locations"]) for a in details["artifacts"]), 1)
        second = roulette.Store(self.path)
        try:
            self.assertIsNone(second.pick("another-process", 3600))
        finally:
            second.close()

    def test_no_repeats_before_queue_exhaustion(self):
        self.store.seed([component(f"item-{i}", f"family-{i % 3}") for i in range(30)])
        selected = set()
        for _ in range(30):
            job = self.store.pick("test", 3600)
            self.assertNotIn(job["id"], selected)
            selected.add(job["id"])
            self.store.finish(job["id"], job["lease_token"], "done")
        self.assertIsNone(self.store.pick("test", 3600))
        self.assertEqual(self.store.stats()["done_percent"], 100)

    def test_parallel_processes_reserve_distinct_components(self):
        self.store.seed([component(f"item-{i}") for i in range(12)])

        def invoke(i):
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--db",
                    str(self.path),
                    "pick",
                    "--worker",
                    f"worker-{i}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            jobs = list(pool.map(invoke, range(12)))
        self.assertEqual(len({job["id"] for job in jobs}), 12)
        self.assertEqual(len({job["lease_token"] for job in jobs}), 12)
        self.assertIsNone(self.store.pick("last-worker", 3600))

    def test_old_token_cannot_finish_reassigned_job(self):
        self.store.seed([component("sample")])
        job = self.store.pick("old", 3600)
        self.store.db.execute("UPDATE components SET lease_until=?", (time.time() - 1,))
        replacement = self.store.pick("new", 3600)
        self.assertNotEqual(job["lease_token"], replacement["lease_token"])
        with self.assertRaisesRegex(roulette.RouletteError, "owned by another"):
            self.store.finish("sample", job["lease_token"], "done")
        self.store.finish("sample", replacement["lease_token"], "done")
        self.assertEqual(
            [e["action"] for e in self.store.history("sample")],
            ["reserved", "expired", "reserved", "done"],
        )

    def test_expired_worker_cannot_finish_or_renew(self):
        self.store.seed([component("sample")])
        job = self.store.pick("old", 3600)
        self.store.db.execute("UPDATE components SET lease_until=?", (time.time() - 1,))
        for action in ("done", "heartbeat", "skip", "release"):
            with self.subTest(action=action), self.assertRaises(roulette.RouletteError):
                self.store.finish("sample", job["lease_token"], action)

    def test_expiry_is_checked_after_acquiring_write_lock(self):
        self.store.seed([component("sample")])
        job = self.store.pick("old", 3600)
        from contextlib import contextmanager

        real_transaction = self.store.transaction

        @contextmanager
        def delayed_transaction():
            with real_transaction():
                self.store.db.execute(
                    "UPDATE components SET lease_until=?", (time.time() - 1,)
                )
                yield

        with (
            patch.object(self.store, "transaction", delayed_transaction),
            self.assertRaises(roulette.RouletteError),
        ):
            self.store.finish("sample", job["lease_token"], "done")

    def test_heartbeat_extends_lease_without_changing_token(self):
        self.store.seed([component("sample")])
        job = self.store.pick("test", 10)
        renewed = self.store.finish(
            "sample", job["lease_token"], "heartbeat", lease_seconds=3600
        )
        self.assertGreater(renewed["lease_until"], job["lease_until"])
        self.assertEqual(renewed["lease_token"], job["lease_token"])
        self.assertEqual(renewed["attempts"], 1)

    def test_heartbeat_never_shortens_lease(self):
        self.store.seed([component("sample")])
        job = self.store.pick("test", 7200)
        renewed = self.store.finish(
            "sample", job["lease_token"], "heartbeat", lease_seconds=60
        )
        self.assertEqual(renewed["lease_until"], job["lease_until"])

    def test_release_skip_and_explicit_reopen(self):
        self.store.seed([component("sample")])
        first = self.store.pick("test", 3600)
        self.store.finish("sample", first["lease_token"], "release", "Pipeline failed")
        second = self.store.pick("test", 3600)
        self.assertEqual(second["attempts"], 2)
        self.store.finish(
            "sample", second["lease_token"], "skip", "Feature not installed"
        )
        self.assertIsNone(self.store.pick("test", 3600))
        self.assertEqual(self.store.stats()["done_percent"], 0)
        self.store.reopen("sample", "Feature enabled")
        self.assertIsNotNone(self.store.pick("test", 3600))

    def test_cannot_reopen_in_progress_work(self):
        self.store.seed([component("sample")])
        self.store.pick("test", 3600)
        with self.assertRaisesRegex(roulette.RouletteError, "release"):
            self.store.reopen("sample", "Steal")

    def test_filter_source_focus_family_and_inventory(self):
        self.store.seed(
            [
                component("one", "network", ["one.dll"], ["rce"]),
                component("two", "storage", ["two.sys"], ["lpe"]),
                component("three", "network", focus=["rce"]),
            ]
        )
        self.add(record("one.dll", source="image-a"))
        self.add(record("two.sys", source="image-b"))
        self.assertIsNone(self.store.pick("test", 3600, source="image-a", focus="lpe"))
        self.assertEqual(
            self.store.pick("test", 3600, family="network", source="image-a")["id"],
            "one",
        )
        self.assertEqual(
            self.store.pick("test", 3600, inventoried_only=True)["id"], "two"
        )
        self.assertIsNone(self.store.pick("test", 3600, inventoried_only=True))
        self.assertTrue(self.store.pick("test", 3600)["inventory_required"])

    def test_deduplicate_hashes_paths_and_case_insensitive_names(self):
        self.store.seed([component("sample", patterns=["SAMPLE.DLL"])])
        value = record()
        self.add(value)
        self.add(value)
        self.add(record("SAMPLE.DLL", path="C:\\Windows\\WinSxS\\assembly\\SAMPLE.DLL"))
        self.assertEqual(self.store.stats()["total"], 1)
        self.assertEqual(self.store.stats()["unique_artifacts"], 1)
        self.assertEqual(
            len(self.store.details("sample")["artifacts"][0]["locations"]), 2
        )

    def test_unknown_binary_is_added_without_focus_claims(self):
        key = self.add(record("unusual.sys"))
        self.assertEqual(key, "binary:unusual.sys")
        details = self.store.details(key)
        self.assertEqual(details["family"], "uncatalogued-drivers")
        self.assertEqual(details["focus"], [])
        self.assertEqual(details["origin"], "discovered")

    def test_ambiguous_catalog_patterns_rollback_import(self):
        self.store.seed(
            [
                component("one", patterns=["sample.*"]),
                component("two", patterns=["*.dll"]),
            ]
        )
        with self.assertRaisesRegex(roulette.RouletteError, "ambiguous"):
            self.add(record())
        self.assertEqual(self.store.stats()["unique_artifacts"], 0)

    def test_malformed_manifest_rolls_back_all_rows(self):
        path = Path(self.temp.name) / "broken.jsonl"
        path.write_text(json.dumps(record()) + '\n{"bad": true}\n', encoding="utf-8")
        with self.assertRaisesRegex(roulette.RouletteError, ":2:"):
            roulette.import_jsonl(self.store, path)
        self.assertEqual(self.store.stats()["total"], 0)
        self.assertEqual(self.store.stats()["unique_artifacts"], 0)

    def test_manifest_bom_unicode_and_idempotent_import(self):
        path = Path(self.temp.name) / "inventory.jsonl"
        value = record("試験.dll")
        path.write_text(
            json.dumps(value, ensure_ascii=False) + "\n\n", encoding="utf-8-sig"
        )
        roulette.import_jsonl(self.store, path)
        roulette.import_jsonl(self.store, path)
        self.assertEqual(self.store.stats()["total"], 1)
        self.assertEqual(len(self.store.details("binary:試験.dll")["artifacts"]), 1)

    def test_replaying_old_inventory_does_not_replace_new_location(self):
        old = {**record(content=b"old"), "observed_at": 1000}
        new = {**record(content=b"new"), "observed_at": 2000}
        self.add(old)
        self.add(new)
        self.add(old)
        details = self.store.details("binary:sample.dll")
        by_hash = {artifact["sha256"]: artifact for artifact in details["artifacts"]}
        self.assertEqual(by_hash[old["sha256"]]["locations"], [])
        self.assertEqual(len(by_hash[new["sha256"]]["locations"]), 1)
        self.assertEqual(by_hash[old["sha256"]]["last_seen"], roulette.iso(1000))

    def test_conflicting_hash_metadata_is_rejected(self):
        value = record()
        self.add(value)
        with self.assertRaisesRegex(roulette.RouletteError, "conflicting"):
            self.add({**value, "size": value["size"] + 1})
        self.assertEqual(self.store.stats()["unique_artifacts"], 1)

    def test_invalid_manifest_fields_are_rejected(self):
        for field, value in [
            ("sha256", "bad"),
            ("size", True),
            ("size", -1),
            ("size", 2**63),
            ("name", "a/b.dll"),
            ("name", "a\n## heading.dll"),
            ("name", "a\x85b.dll"),
            ("path", ""),
            ("path", "C:\\Windows\\a\r\nb.dll"),
            ("source", "lab\u2028two"),
            ("machine", "x64\x1b[2J"),
            ("build", "26100\n.1"),
            ("observed_at", float("nan")),
            ("observed_at", 10**20),
        ]:
            with (
                self.subTest(field=field, value=value),
                self.assertRaises(roulette.RouletteError),
            ):
                roulette.validate_record({**record(), field: value})

    def test_manifest_accepts_largest_sqlite_integer_size(self):
        largest = 2**63 - 1
        validated = roulette.validate_record({**record(), "size": largest})
        with self.store.transaction():
            self.store.add_record(validated, self.store.matchers())
        self.assertEqual(self.store.stats()["unique_artifacts"], 1)

    def test_db_schema_rejects_unsupported_version(self):
        for version in (1, 999):
            with self.subTest(version=version):
                self.store.db.execute(f"PRAGMA user_version = {version}")
                with self.assertRaisesRegex(roulette.RouletteError, "unsupported"):
                    roulette.Store(self.path)

    def test_schema_prevents_unowned_in_progress_state(self):
        self.store.seed([component("one")])
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.db.execute("UPDATE components SET status='in_progress'")


class InventoryTests(unittest.TestCase):
    def test_winsxs_default_exclusion_and_explicit_opt_in(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            write_pe(root / "Windows" / "System32" / "active.dll")
            write_pe(root / "Windows" / "wInSxS" / "stored.dll")
            records = list(roulette.scan([root], "test", "build"))
            self.assertEqual([record["name"] for record in records], ["active.dll"])
            records = list(roulette.scan([root], "test", "build", include_winsxs=True))
            self.assertEqual(
                {record["name"] for record in records}, {"active.dll", "stored.dll"}
            )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_pe_scan_checks_headers_hashes_and_architecture(self):
        raw = write_pe(self.root / "sample.DLL")
        write_pe(self.root / "driver.sys", machine=0xAA64)
        (self.root / "fake.exe").write_text("not an executable")
        (self.root / "note.txt").write_text("not selected")
        summary = {}
        records = list(roulette.scan([self.root], "image", "build", summary=summary))
        self.assertEqual(len(records), 2)
        by_name = {r["name"]: r for r in records}
        self.assertEqual(
            by_name["sample.DLL"]["sha256"], hashlib.sha256(raw).hexdigest()
        )
        self.assertEqual(by_name["driver.sys"]["machine"], "arm64")
        self.assertEqual(summary["ignored_non_pe"], 1)

    def test_all_files_finds_unusual_pe_extension(self):
        write_pe(self.root / "resource.odd")
        self.assertEqual(list(roulette.scan([self.root], "test", "")), [])
        self.assertEqual(
            len(list(roulette.scan([self.root], "test", "", all_files=True))), 1
        )

    def test_bad_pe_offsets_are_ignored(self):
        path = self.root / "bad.dll"
        data = bytearray(64)
        data[:2] = b"MZ"
        for offset in (0, 20, 64, 0xFFFFFFFF):
            struct.pack_into("<I", data, 0x3C, offset)
            path.write_bytes(data)
            self.assertIsNone(roulette.pe_record(path))

    def test_overlapping_roots_exclusions_and_hardlinks(self):
        original = self.root / "System32" / "sample.dll"
        write_pe(original)
        hardlink = self.root / "WinSxS" / "sample.dll"
        hardlink.parent.mkdir()
        try:
            os.link(original, hardlink)
        except OSError:
            self.skipTest("filesystem does not support hard links")
        with patch.object(roulette, "pe_record", wraps=roulette.pe_record) as read:
            records = list(
                roulette.scan(
                    [self.root, original.parent], "test", "", include_winsxs=True
                )
            )
        self.assertEqual(len(records), 2)
        self.assertEqual(read.call_count, 1)
        records = list(
            roulette.scan(
                [self.root], "test", "", excludes=["winsxs"], include_winsxs=True
            )
        )
        self.assertEqual(len(records), 1)

    def test_links_and_directory_cycles_are_not_followed(self):
        write_pe(self.root / "sample.dll")
        try:
            (self.root / "cycle").symlink_to(self.root, target_is_directory=True)
            (self.root / "alias.dll").symlink_to(self.root / "sample.dll")
        except OSError:
            self.skipTest("symlink creation is unavailable")
        summary = {}
        records = list(roulette.scan([self.root], "test", "", summary=summary))
        self.assertEqual(len(records), 1)
        self.assertEqual(summary["links_skipped"], 2)

    def test_read_failures_report_partial_inventory(self):
        write_pe(self.root / "sample.dll")
        summary = {}
        with patch.object(
            roulette, "pe_record", side_effect=PermissionError("test access denied")
        ):
            records = list(roulette.scan([self.root], "test", "", summary=summary))
        self.assertEqual(records, [])
        self.assertEqual(summary["errors"], 1)
        self.assertIn("access denied", summary["error_samples"][0]["error"])

    @unittest.skipIf(os.name == "nt", "Windows filenames cannot hold a newline")
    def test_scan_reports_control_characters_in_a_path_as_an_error(self):
        write_pe(self.root / "good.dll")
        bad = self.root / "bad\n## heading.dll"
        write_pe(bad)
        summary = {}
        records = list(roulette.scan([self.root], "test", "", summary=summary))
        self.assertEqual([item["name"] for item in records], ["good.dll"])
        self.assertEqual(summary["pe_files"], 1)
        self.assertEqual(summary["errors"], 1)
        self.assertEqual(summary["error_samples"][0]["path"], str(bad))
        self.assertIn("control characters", summary["error_samples"][0]["error"])

    def run_cli(self, *args, expected=0):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, args)],
            cwd=self.root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        return json.loads(result.stdout) if result.stdout else json.loads(result.stderr)

    def test_refused_inventory_leaves_no_output_file(self):
        winsxs = self.root / "image" / "WinSxS"
        write_pe(winsxs / "sample.dll")
        manifest = self.root / "inventory.jsonl"
        scan = ("inventory", "--root", winsxs, "--output", manifest)
        for extra, message in (
            (("--source", "lab"), "--include-winsxs"),
            (("--source", "lab\ntwo", "--include-winsxs"), "control characters"),
            (
                ("--source", "lab", "--build", "1\n2", "--include-winsxs"),
                "control characters",
            ),
        ):
            with self.subTest(extra=extra):
                error = self.run_cli(*scan, *extra, expected=1)
                self.assertIn(message, error["error"])
                self.assertFalse(manifest.exists())
        output = self.run_cli(*scan, "--source", "lab", "--include-winsxs")
        self.assertEqual(output["pe_files"], 1)
        self.assertTrue(manifest.exists())

    def test_import_reports_oversized_size_with_its_line_number(self):
        manifest = self.root / "inventory.jsonl"
        manifest.write_text(json.dumps({**record(), "size": 10**30}) + "\n")
        db = self.root / "queue.sqlite3"
        self.run_cli("--db", db, "init")
        error = self.run_cli("--db", db, "import", manifest, expected=1)
        self.assertIn("inventory.jsonl:1:", error["error"])
        self.assertIn("size", error["error"])

    def test_cli_roundtrip_inventory_pick_done_export_and_import(self):
        binary_root = self.root / "Windows"
        write_pe(binary_root / "System32" / "spoolsv.exe")
        manifest = self.root / "inventory.jsonl"
        output = self.run_cli(
            "inventory",
            "--root",
            binary_root,
            "--source",
            "lab",
            "--build",
            "test",
            "--output",
            manifest,
        )
        self.assertEqual(output["pe_files"], 1)
        self.assertFalse((self.root / "roulette.sqlite3").exists())
        db = self.root / "queue.sqlite3"
        self.run_cli("--db", db, "init")
        self.run_cli("--db", db, "import", manifest)
        job = self.run_cli("--db", db, "pick", "--inventoried-only")
        self.assertEqual(job["id"], "print-spooler")
        self.run_cli(
            "--db",
            db,
            "done",
            job["id"],
            "--token",
            job["lease_token"],
            "--note",
            "Reviewed",
        )
        self.run_cli("--db", db, "inventory", "--root", binary_root, "--source", "lab")
        self.run_cli("--db", db, "pick", "--inventoried-only", expected=2)
        exported = self.root / "export.jsonl"
        self.run_cli("--db", db, "export", exported)
        self.assertEqual(len(exported.read_text().splitlines()), 1)
        self.run_cli("--db", db, "export", exported, expected=1)
        self.run_cli("--db", db, "import", exported)
        details = self.run_cli("--db", db, "show", "print-spooler")
        self.assertEqual(details["status"], "done")
        self.assertEqual(len(details["artifacts"]), 1)

    def test_cli_missing_db_and_invalid_lease_fail_cleanly(self):
        result = self.run_cli("stats", expected=1)
        self.assertIn("init first", result["error"])
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "pick", "--lease-seconds", "-1"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("Traceback", result.stderr)

    def test_json_output_supports_unicode_on_ascii_console(self):
        binary_root = self.root / "Windows"
        write_pe(binary_root / "試験.dll")
        self.run_cli("init")
        self.run_cli("inventory", "--root", binary_root)
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "pick", "--inventoried-only"],
            cwd=self.root,
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONIOENCODING": "ascii"},
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["id"], "binary:試験.dll")


class CatalogTests(unittest.TestCase):
    def test_shipped_catalog_is_valid_and_basename_patterns_are_disjoint(self):
        entries = roulette.validate_catalog(json.loads(roulette.CATALOG.read_text()))
        self.assertGreaterEqual(len(entries), 50)
        patterns = [
            (entry["id"], pattern.casefold())
            for entry in entries
            for pattern in entry["patterns"]
        ]
        for owner, name in patterns:
            matched = {
                key
                for key, pattern in patterns
                if roulette.fnmatch.fnmatchcase(name, pattern)
            }
            self.assertEqual(matched, {owner}, name)

    def test_catalog_rejects_duplicate_ids_and_unknown_focus(self):
        for entries in (
            [component("same"), component("same")],
            [component("one", focus=["made-up"])],
            [component("bad/id")],
        ):
            with (
                self.subTest(entries=entries),
                self.assertRaises(roulette.RouletteError),
            ):
                roulette.validate_catalog(entries)


if __name__ == "__main__":
    unittest.main()
