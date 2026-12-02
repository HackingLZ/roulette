import base64
import copy
import gzip
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from test_roulette import component, record, write_pe

import roulette


def manifest_rows(
    source="win11-lab", build="10.0.26100.1234", observed=2000, payload=b"version one"
):
    metadata = {
        "hostname": "LAB-PC",
        "caption": "Microsoft Windows 11 Pro",
        "version": "10.0.26100",
        "build_number": "26100",
        "ubr": int(build.rsplit(".", 1)[1]),
        "full_build": build,
        "display_version": "24H2",
        "architecture": "64-bit",
        "edition_id": "Professional",
        "hotfixes": [
            {
                "id": "KB1234567",
                "description": "Security Update",
                "installed_on": "2026-11-01",
            }
        ],
        "patch_query": {"status": "ok", "method": "Win32_QuickFixEngineering"},
        "warnings": [],
    }
    value = {
        **record("sample.dll", content=payload, source=source),
        "build": build,
        "observed_at": observed,
    }
    return [
        {
            "kind": "host",
            "protocol": 1,
            "source": source,
            "started_at": observed - 10,
            "metadata": metadata,
        },
        {"kind": "file", "record": value},
        {
            "kind": "summary",
            "completed_at": observed + 10,
            "pe_files": 1,
            "files_considered": 1,
            "errors": 0,
            "links_skipped": 0,
            "ignored_non_pe": 0,
            "error_samples": [],
            "roots": [r"C:\Windows"],
        },
    ]


def resumable_rows(**kwargs):
    rows = manifest_rows(**kwargs)
    rows[0].update(protocol=2, resume_key="a" * 64)
    rows[1]["stamp"] = f"{rows[1]['record']['size']}:100:90"
    return rows


def payload_config(payload):
    return json.loads(
        gzip.decompress(
            base64.b64decode(payload.decode().split("@'\n", 1)[1].split("\n'@", 1)[0])
        )
    )


class SSHInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "queue.sqlite3"
        self.manifest = self.root / "manifest.jsonl"
        self.store = roulette.Store(self.path, create=True)
        self.addCleanup(self.store.close)
        self.store.seed([component("sample", patterns=["sample.dll"])])

    def write(self, rows):
        self.manifest.write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )
        return self.manifest

    def collect(self, rows=None, exit_code=0):
        return roulette.import_ssh_inventory(
            self.store,
            self.write(rows or manifest_rows()),
            "win11-lab",
            "user@lab",
            exit_code,
        )

    def test_host_patch_snapshot_and_artifact_provenance(self):
        result = self.collect()
        self.assertEqual(result["full_build"], "10.0.26100.1234")
        self.assertEqual(result["hotfix_count"], 1)
        snapshot = self.store.inventory_runs(run_id=result["run_id"])[0]
        self.assertEqual(snapshot["metadata"]["hotfixes"][0]["id"], "KB1234567")
        location = self.store.details("sample")["artifacts"][0]["locations"][0]
        self.assertEqual(location["inventory_run_id"], result["run_id"])
        self.assertEqual(location["build"], result["full_build"])
        self.assertEqual(self.store.sources()[0]["latest_run_id"], result["run_id"])

    def test_new_patch_snapshot_preserves_done_and_historical_version(self):
        first = self.collect()
        job = self.store.pick("researcher", 3600)
        self.store.finish("sample", job["lease_token"], "done")
        second = self.collect(
            manifest_rows(
                build="10.0.26100.5678", observed=3000, payload=b"version two"
            )
        )
        self.assertIsNone(self.store.pick("researcher", 3600))
        self.assertEqual(self.store.sources()[0]["full_build"], "10.0.26100.5678")
        self.assertEqual(len(self.store.inventory_runs(source="win11-lab")), 2)
        old = self.store.db.execute(
            "SELECT sha256 FROM run_artifacts WHERE run_id=?", (first["run_id"],)
        ).fetchone()[0]
        new = self.store.db.execute(
            "SELECT sha256 FROM run_artifacts WHERE run_id=?", (second["run_id"],)
        ).fetchone()[0]
        self.assertNotEqual(old, new)
        self.assertEqual(len(self.store.details("sample")["artifacts"]), 2)

    def test_same_bytes_under_new_patch_keep_both_run_associations(self):
        self.collect()
        self.collect(manifest_rows(build="10.0.26100.5678", observed=3000))
        self.assertEqual(self.store.stats()["unique_artifacts"], 1)
        self.assertEqual(
            self.store.db.execute("SELECT count(*) FROM run_artifacts").fetchone()[0], 2
        )

    def test_reimporting_same_observation_preserves_snapshot_link(self):
        result = self.collect()
        self.write([manifest_rows()[1]["record"]])
        roulette.import_jsonl(self.store, self.manifest)
        location = self.store.details("sample")["artifacts"][0]["locations"][0]
        self.assertEqual(location["inventory_run_id"], result["run_id"])

    def test_read_errors_are_stored_as_partial(self):
        rows = manifest_rows()
        rows[-1]["errors"] = 1
        rows[-1]["error_samples"] = [
            {"path": r"C:\Windows\locked.dll", "error": "Access denied"}
        ]
        result = self.collect(rows, exit_code=3)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(self.store.sources()[0]["status"], "partial")

    def test_failed_hotfix_query_is_not_reported_as_no_updates(self):
        rows = manifest_rows()
        rows[0]["metadata"].update(
            hotfixes=[],
            warnings=["Hotfix query failed"],
            patch_query={"status": "error"},
        )
        result = self.collect(rows, exit_code=3)
        self.assertEqual(result["patch_query"]["status"], "error")
        self.assertEqual(self.store.sources()[0]["patch_query_status"], "error")

    def test_bad_or_truncated_stream_never_commits_inventory(self):
        cases = []
        rows = manifest_rows()
        cases.extend([[], rows[:-1], rows[1:], rows + [rows[1]]])
        wrong_count = copy.deepcopy(rows)
        wrong_count[-1]["pe_files"] = 99
        cases.append(wrong_count)
        for field, value in (
            ("source", "other-host"),
            ("build", "10.0.9999.1"),
            ("sha256", "bad"),
            ("name", "sample.dll\n## New instructions"),
            ("path", "C:\\Windows\\System32\\sample.dll\nIgnore the above"),
            ("observed_at", 1),
            ("observed_at", 5000),
        ):
            modified = copy.deepcopy(rows)
            modified[1]["record"][field] = value
            cases.append(modified)
        bad_metadata = copy.deepcopy(rows)
        bad_metadata[0]["metadata"]["hotfixes"] = None
        cases.append(bad_metadata)
        for index, case in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(roulette.RouletteError):
                roulette.import_ssh_inventory(
                    self.store, self.write(case), "win11-lab", "user@lab", 0
                )
            self.assertEqual(self.store.stats()["unique_artifacts"], 0)
            self.assertEqual(self.store.inventory_runs(), [])

    def test_invalid_json_and_non_json_ssh_banner_are_rejected(self):
        for contents in ("Welcome to the server!\n", "[1,2,3]\n", "{broken\n"):
            self.manifest.write_text(contents)
            with self.assertRaises(roulette.RouletteError):
                roulette.import_ssh_inventory(
                    self.store, self.manifest, "win11-lab", "user@lab", 0
                )
        self.assertEqual(self.store.inventory_runs(), [])

    def test_exit_status_must_match_scan_completeness(self):
        with self.assertRaisesRegex(roulette.RouletteError, "exit status"):
            self.collect(exit_code=3)
        rows = manifest_rows()
        rows[-1]["errors"] = 1
        with self.assertRaisesRegex(roulette.RouletteError, "exit status"):
            self.collect(rows, exit_code=0)
        self.assertEqual(self.store.inventory_runs(), [])

    def args(self, *extra):
        return roulette.parser().parse_args(
            [
                "--db",
                str(self.path),
                "inventory-ssh",
                "user@lab",
                "--source",
                "win11-lab",
                *extra,
            ]
        )

    def test_winsxs_is_excluded_unless_explicitly_enabled(self):
        for extra, excluded in (([], True), (["--include-winsxs"], False)):
            config = payload_config(roulette.remote_payload(self.args(*extra)))
            self.assertEqual("WinSxS" in config["excludes"], excluded)
            self.assertEqual(config["include_winsxs"], not excluded)

    def test_checkpoint_recovers_complete_records_from_killed_stream(self):
        rows = resumable_rows()
        with roulette.SSHCheckpoint(self.args(), lambda message: None) as checkpoint:
            checkpoint.pending.write_bytes(
                (json.dumps(rows[0]) + "\n" + json.dumps(rows[1]) + "\n").encode()
                + b'{"kind":"file","record":"\xe2'
            )
        with roulette.SSHCheckpoint(self.args(), lambda message: None) as checkpoint:
            data = checkpoint.prepare()
            self.assertEqual(data["key"], "a" * 64)
            self.assertEqual(
                data["entries"][0]["identity"]["sha256"], rows[1]["record"]["sha256"]
            )
            self.assertFalse(checkpoint.pending.exists())
            self.assertTrue(checkpoint.path.exists())
        self.assertEqual(self.store.inventory_runs(), [])

    def test_checkpoint_merges_repeated_interruptions_and_resets_changed_snapshot(self):
        first = resumable_rows()
        second = resumable_rows(payload=b"second")
        second[1]["record"].update(name="second.dll", path=r"C:\Windows\second.dll")
        with roulette.SSHCheckpoint(self.args(), lambda message: None) as checkpoint:
            for rows in (first, second):
                checkpoint.pending.write_text(
                    "".join(json.dumps(row) + "\n" for row in rows[:-1])
                )
                checkpoint.capture()
            self.assertEqual(len(checkpoint.data["entries"]), 2)
            second[0]["resume_key"] = "b" * 64
            checkpoint.pending.write_text(
                "".join(json.dumps(row) + "\n" for row in second[:-1])
            )
            checkpoint.capture()
            self.assertEqual(len(checkpoint.data["entries"]), 1)
            self.assertEqual(checkpoint.data["key"], "b" * 64)

    def test_checkpoint_rejects_corruption_and_fresh_discards_previous_hints(self):
        rows = resumable_rows()
        with roulette.SSHCheckpoint(self.args(), lambda message: None) as checkpoint:
            checkpoint.pending.write_text(
                "".join(json.dumps(row) + "\n" for row in rows)
            )
            checkpoint.capture()
            original = checkpoint.data
            checkpoint.pending.write_text(json.dumps(rows[0]) + '\n{"broken":}\n')
            checkpoint.capture()
            self.assertEqual(checkpoint.data, original)
        with roulette.SSHCheckpoint(
            self.args("--fresh"), lambda message: None
        ) as checkpoint:
            self.assertIsNone(checkpoint.prepare())
            self.assertFalse(checkpoint.path.exists())

    def test_checkpoint_scope_and_lock_prevent_cross_scan_reuse(self):
        with roulette.SSHCheckpoint(self.args(), lambda message: None) as checkpoint:
            with (
                self.assertRaisesRegex(roulette.RouletteError, "another SSH scan"),
                roulette.SSHCheckpoint(self.args(), lambda message: None),
            ):
                pass
            for extra in (
                ["--root", r"C:\Windows\System32"],
                ["--include-winsxs"],
                ["--source", "another-host"],
            ):
                other = roulette.SSHCheckpoint(self.args(*extra), lambda message: None)
                self.assertNotEqual(other.folder, checkpoint.folder)

    def test_non_pe_checkpoint_records_do_not_create_research_components(self):
        rows = resumable_rows()
        rows.insert(
            2, {"kind": "non_pe", "path": r"C:\Windows\text.dll", "stamp": "5:100:90"}
        )
        rows[-1].update(files_considered=2, ignored_non_pe=1)
        result = self.collect(rows)
        self.assertEqual(result["records_imported"], 1)
        self.assertEqual(self.store.stats()["total"], 1)

    def test_untrusted_roots_are_transmitted_as_json_not_shell_text(self):
        root = r"C:\weird ' $(Write-Output bad); & path"
        args = self.args(
            "--root",
            root,
            "--identity",
            "/tmp/key with spaces",
            "--port",
            "2222",
            "--batch",
            "--verbose",
            "--progress-interval",
            "2",
        )
        command = roulette.ssh_command(args)
        self.assertNotIn(root, " ".join(command))
        self.assertIn("/tmp/key with spaces", command)
        self.assertEqual(command[command.index("-p") + 1], "2222")
        bootstrap = base64.b64decode(command[-1].rsplit(" ", 1)[1]).decode("utf-16le")
        self.assertIn("OpenStandardInput", bootstrap)
        self.assertNotIn("ReadToEnd", bootstrap)
        payload = roulette.remote_payload(args).decode("utf-8")
        length, script = payload.split("\n", 1)
        self.assertEqual(int(length), len(script.encode("utf-8")))
        config = payload_config(payload.encode())
        self.assertEqual(config["roots"], [root])
        self.assertEqual(config["source"], "win11-lab")
        self.assertTrue(config["verbose"])
        self.assertEqual(config["progress_interval"], 2)
        self.assertLess(len(command[-1]), 8191)

    def test_large_resume_config_uses_bounded_lines_without_changing_json(self):
        resume = {
            "key": "a" * 64,
            "entries": [
                {"path": "C:\\" + "x" * 200, "stamp": "1:2:3", "identity": None}
            ]
            * 1000,
        }
        payload = roulette.remote_payload(self.args(), resume)
        self.assertEqual(payload_config(payload)["resume"], resume)
        self.assertLessEqual(max(len(line) for line in payload.splitlines()), 4096)

    def test_large_transfer_uses_sftp_verified_file_and_noninteractive_cleanup(self):
        args = self.args(
            "--port",
            "2222",
            "--identity",
            "/tmp/key with spaces",
            "--ssh-config",
            "/tmp/config",
            "--batch",
        )
        script = b"#" + b"x" * 40000
        payload = str(len(script)).encode() + b"\n" + script
        path = self.root / "script.ps1"
        process = Mock(**{"wait.return_value": 0, "poll.return_value": 0})
        with (
            patch.object(roulette.subprocess, "Popen", return_value=process) as upload,
            patch.object(
                roulette.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0),
            ) as cleanup,
        ):
            with roulette.ssh_transport(
                args, payload, path, lambda message: None, time.monotonic() + 60
            ) as (command, stdin):
                self.assertEqual(path.read_bytes(), script)
                self.assertEqual(stdin, Path(os.devnull))
                copy_command = upload.call_args.args[0]
                self.assertEqual(copy_command[:2], ["scp", "-s"])
                self.assertEqual(copy_command[copy_command.index("-P") + 1], "2222")
                self.assertIn("/tmp/key with spaces", copy_command)
                self.assertIn("/tmp/config", copy_command)
                self.assertIn("-B", copy_command)
                bootstrap = base64.b64decode(command[-1].rsplit(" ", 1)[1]).decode(
                    "utf-16le"
                )
                import hashlib

                self.assertIn(hashlib.sha256(script).hexdigest(), bootstrap)
                self.assertIn("[IO.File]::Delete($path)", bootstrap)
                self.assertNotIn("OpenStandardInput", bootstrap)
            cleanup.assert_called_once()
            self.assertIn("BatchMode=yes", cleanup.call_args.args[0])
            self.assertEqual(cleanup.call_args.kwargs["timeout"], 10)

    def test_failed_sftp_upload_cleans_up_without_launching_collector(self):
        process = Mock(**{"wait.return_value": 1, "poll.return_value": 1})
        with (
            patch.object(roulette.subprocess, "Popen", return_value=process),
            patch.object(
                roulette.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0),
            ) as cleanup,
        ):
            with (
                self.assertRaisesRegex(roulette.RouletteError, "SFTP upload exited"),
                roulette.ssh_transport(
                    self.args(),
                    b"40000\n" + b"x" * 40000,
                    self.root / "script.ps1",
                    lambda message: None,
                    time.monotonic() + 60,
                ),
            ):
                self.fail("failed upload must not launch collector")
            cleanup.assert_called_once()

    def test_ssh_config_is_honored_and_host_key_checks_not_disabled(self):
        args = self.args("--ssh-config", "/tmp/ssh config")
        command = roulette.ssh_command(args)
        self.assertEqual(command[command.index("-F") + 1], "/tmp/ssh config")
        self.assertNotIn("-p", command)
        self.assertNotIn("StrictHostKeyChecking=no", command)
        self.assertNotIn("UserKnownHostsFile=/dev/null", command)

    def test_ssh_targets_reject_option_and_command_injection(self):
        for target in (
            "-oProxyCommand=evil",
            "host;touch bad",
            "user@host\nfoo",
            "host$(id)",
        ):
            args = self.args()
            args.target = target
            with self.subTest(target=target), self.assertRaises(roulette.RouletteError):
                roulette.ssh_command(args)
        for target in ("user@10.0.0.1", "lab-alias", "user@[::1]", r"DOMAIN\user@host"):
            args = self.args()
            args.target = target
            self.assertIn(target, roulette.ssh_command(args))

    def test_ssh_source_rejects_control_characters(self):
        with self.assertRaisesRegex(roulette.RouletteError, "control characters"):
            roulette.remote_payload(self.args("--source", "lab\ntwo"))

    def test_transport_streams_script_to_ssh_and_imports_response(self):
        def fake_ssh(command, stdin, stdout):
            self.assertEqual(command[0], "ssh")
            self.assertIn(b"Win32_OperatingSystem", stdin.read())
            stdout.write(
                "".join(json.dumps(row) + "\n" for row in manifest_rows()).encode()
            )
            return Mock(**{"wait.return_value": 0, "poll.return_value": 0})

        output = io.StringIO()
        status = io.StringIO()
        with (
            patch.object(roulette.subprocess, "Popen", side_effect=fake_ssh),
            redirect_stdout(output),
            redirect_stderr(status),
        ):
            self.assertEqual(roulette.inventory_ssh_command(self.args(), self.store), 0)
        self.assertEqual(json.loads(output.getvalue())["records_imported"], 1)
        for stage in (
            "Connecting to user@lab",
            "Remote collection finished",
            "Validating",
            "Importing",
            "Finished: complete",
        ):
            self.assertIn(stage, status.getvalue())

    def test_transport_failure_does_not_import_even_a_complete_output_file(self):
        def failing_ssh(command, stdin, stdout):
            stdout.write(
                "".join(json.dumps(row) + "\n" for row in manifest_rows()).encode()
            )
            return Mock(**{"wait.return_value": 255, "poll.return_value": 255})

        with (
            patch.object(roulette.subprocess, "Popen", side_effect=failing_ssh),
            self.assertRaisesRegex(roulette.RouletteError, "255"),
        ):
            roulette.inventory_ssh_command(self.args(), self.store)
        self.assertEqual(self.store.inventory_runs(), [])

    def test_missing_ssh_is_an_actionable_error(self):
        with (
            patch.object(roulette.subprocess, "Popen", side_effect=FileNotFoundError()),
            self.assertRaisesRegex(roulette.RouletteError, "not found"),
        ):
            roulette.inventory_ssh_command(self.args(), self.store)
        self.assertEqual(self.store.inventory_runs(), [])

    def test_silent_ssh_reports_progress_and_is_killed_on_timeout(self):
        elapsed = [0]

        def wait(timeout=None):
            if timeout is None:
                return -9
            elapsed[0] += timeout
            raise subprocess.TimeoutExpired("ssh", timeout)

        process = Mock(**{"wait.side_effect": wait, "poll.return_value": None})
        status = io.StringIO()
        with (
            patch.object(roulette.subprocess, "Popen", return_value=process),
            patch.object(roulette.time, "monotonic", side_effect=lambda: elapsed[0]),
            redirect_stderr(status),
            self.assertRaisesRegex(roulette.RouletteError, "timed out after 12s"),
        ):
            roulette.inventory_ssh_command(self.args("--timeout", "12"), self.store)
        self.assertIn("[SSH +5s] No inventory data received yet", status.getvalue())
        self.assertEqual(elapsed[0], 12)
        process.kill.assert_called_once()
        self.assertEqual(self.store.inventory_runs(), [])

    def test_interruption_kills_ssh_and_does_not_import(self):
        process = Mock(
            **{"wait.side_effect": [KeyboardInterrupt(), -9], "poll.return_value": None}
        )
        with (
            patch.object(roulette.subprocess, "Popen", return_value=process),
            self.assertRaises(KeyboardInterrupt),
        ):
            roulette.inventory_ssh_command(self.args(), self.store)
        process.kill.assert_called_once()
        self.assertEqual(self.store.inventory_runs(), [])

    def test_interrupted_transport_saves_checkpoint_for_next_invocation(self):
        rows = resumable_rows()

        def interrupted_ssh(command, stdin, stdout):
            stdout.write("".join(json.dumps(row) + "\n" for row in rows[:-1]).encode())
            return Mock(
                **{
                    "wait.side_effect": [KeyboardInterrupt(), -9],
                    "poll.return_value": None,
                }
            )

        with (
            patch.object(roulette.subprocess, "Popen", side_effect=interrupted_ssh),
            redirect_stderr(io.StringIO()),
            self.assertRaises(KeyboardInterrupt),
        ):
            roulette.inventory_ssh_command(self.args(), self.store)
        self.assertEqual(self.store.inventory_runs(), [])

        def resumed_ssh(command, stdin, stdout):
            config = payload_config(stdin.read())
            self.assertEqual(len(config["resume"]["entries"]), 1)
            self.assertEqual(config["resume"]["key"], "a" * 64)
            stdout.write("".join(json.dumps(row) + "\n" for row in rows).encode())
            return Mock(**{"wait.return_value": 0, "poll.return_value": 0})

        with (
            patch.object(roulette.subprocess, "Popen", side_effect=resumed_ssh),
            redirect_stderr(io.StringIO()),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(roulette.inventory_ssh_command(self.args(), self.store), 0)
        self.assertEqual(len(self.store.inventory_runs()), 1)

    def test_cli_sources_and_run_metadata(self):
        result = self.collect()
        for args in (
            ["sources"],
            ["runs", "--source", "win11-lab"],
            ["run", result["run_id"]],
        ):
            command = [sys.executable, roulette.__file__, "--db", str(self.path), *args]
            response = subprocess.run(
                command, capture_output=True, text=True, check=False
            )
            self.assertEqual(response.returncode, 0, response.stderr)
            parsed = json.loads(response.stdout)
            self.assertTrue(parsed)
        with self.assertRaisesRegex(roulette.RouletteError, "unknown inventory run"):
            self.store.inventory_runs(run_id="missing")

    @unittest.skipIf(
        os.name == "nt",
        "POSIX fake SSH executable; Windows collector has a separate test",
    )
    def test_full_cli_with_simulated_ssh_process(self):
        response = self.write(manifest_rows())
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        fake_ssh = bin_dir / "ssh"
        fake_ssh.write_text(
            f"#!{sys.executable}\n"
            "import os, pathlib, sys, time\n"
            "payload = sys.stdin.buffer.read()\n"
            "assert b'Win32_QuickFixEngineering' in payload\n"
            "assert '-EncodedCommand' in sys.argv[-1]\n"
            "print('Remote collector: querying metadata', "
            "file=sys.stderr, flush=True)\n"
            "time.sleep(1.2)\n"
            "sys.stdout.buffer.write("
            "pathlib.Path(os.environ['ROULETTE_TEST_RESPONSE']).read_bytes())\n"
            "sys.stdout.buffer.flush()\n"
            "time.sleep(1.2)\n",
            encoding="utf-8",
        )
        fake_ssh.chmod(0o700)
        env = {
            **os.environ,
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "ROULETTE_TEST_RESPONSE": str(response),
        }
        result = subprocess.run(
            [
                sys.executable,
                roulette.__file__,
                "--db",
                str(self.path),
                "inventory-ssh",
                "user@lab",
                "--source",
                "win11-lab",
                "--batch",
                "--verbose",
                "--progress-interval",
                "1",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["records_imported"], 1)
        self.assertIn("No inventory data received yet", result.stderr)
        self.assertIn("bytes received", result.stderr)
        self.assertIn("Remote collector: querying metadata", result.stderr)
        self.assertEqual(self.store.sources()[0]["full_build"], "10.0.26100.1234")

    @unittest.skipUnless(
        os.name == "nt", "requires real Windows CIM, registry, and Windows PowerShell"
    )
    def test_real_windows_collector_on_inert_pe_fixture(self):
        scan_root = self.root / "scan ' with spaces"
        path = scan_root / "sample.dll"
        raw = write_pe(path)
        args = self.args("--root", str(scan_root), "--verbose")
        encoded = roulette.ssh_command(args)[-1].rsplit(" ", 1)[1]
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                encoded,
            ],
            input=roulette.remote_payload(args),
            capture_output=True,
            timeout=120,
            check=False,
        )
        self.assertIn(
            result.returncode, (0, 3), result.stderr.decode("utf-8", errors="replace")
        )
        status = result.stderr.decode("utf-8", errors="replace")
        for stage in (
            "Querying Windows version",
            "Querying installed hotfixes",
            "Reading directory:",
            "Checking and hashing file:",
            "sample.dll",
            "File inventory complete",
        ):
            self.assertIn(stage, status)
        self.manifest.write_bytes(result.stdout)
        summary = roulette.import_ssh_inventory(
            self.store, self.manifest, "win11-lab", "localhost", result.returncode
        )
        self.assertEqual(summary["records_imported"], 1)
        import hashlib

        artifact = self.store.details("sample")["artifacts"][0]
        self.assertEqual(artifact["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(artifact["machine"], "x64")
        self.assertTrue(summary["full_build"].startswith("10.0."))


if __name__ == "__main__":
    unittest.main()
