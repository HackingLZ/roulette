import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_roulette import component, record

import roulette


class GoalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "queue.sqlite3"
        self.store = roulette.Store(self.db, create=True)
        self.addCleanup(self.store.close)
        self.store.seed([component("one", "network", ["one.dll"], ["rce", "lpe"])])
        with self.store.transaction():
            matchers = self.store.matchers()
            self.store.add_record(record("one.dll", source="host-a"), matchers)
            self.store.add_record(
                record(
                    "one.dll",
                    content=b"v2",
                    source="host-a",
                    path=r"C:\Windows\WinSxS\amd64_x\one.dll",
                ),
                matchers,
            )
            self.store.add_record(record("odd `name|.dll", source="host-a"), matchers)

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, roulette.__file__, "--db", str(self.db), *args],
            capture_output=True,
            text=True,
            timeout=20,
            cwd=self.root,
            check=False,
        )

    def test_goal_describes_the_component_without_reserving_it(self):
        text, summary = roulette.build_goal(self.store, "one", self.db)
        self.assertNotIn("${", text)
        self.assertTrue(text.startswith("/goal "))
        self.assertIn(record("one.dll")["sha256"], text)
        self.assertLess(
            text.index(r"C:\Windows\System32\one.dll"),
            text.index(r"C:\Windows\WinSxS\amd64_x\one.dll"),
        )
        self.assertIn("Local privilege boundary", text)
        self.assertIn("Remotely reachable input", text)
        self.assertNotIn("Authenticated remote management", text)
        self.assertIn("No host snapshot is recorded", text)
        self.assertIn("no live Windows Roulette reservation", text)
        self.assertNotIn("--token", text)
        self.assertEqual(summary["research_dir"], "research/one")
        self.assertFalse(summary["reservation_included"])
        self.assertEqual(self.store.details("one")["status"], "pending")

    def test_live_reservation_commands_carry_the_current_token(self):
        job = self.store.pick("worker", 600, ranking=["one"])
        text, summary = roulette.build_goal(self.store, "one", self.db, hours=5)
        self.assertTrue(summary["reservation_included"])
        self.assertIn(
            f"done one --token {job['lease_token']} --report research/one/REPORT.md",
            text,
        )
        self.assertIn("Research window: 5 hours", text)
        self.store.db.execute("UPDATE components SET lease_until=0 WHERE id='one'")
        self.assertNotIn(
            job["lease_token"], roulette.build_goal(self.store, "one", self.db)[0]
        )

    def test_discovered_binary_gets_triage_and_inventory_text_stays_inert(self):
        key = "binary:odd `name|.dll"
        text, summary = roulette.build_goal(self.store, key, self.db)
        self.assertIn("uncatalogued binary", text)
        self.assertIn("no focus tags", text)
        self.assertNotIn("`name|", text)
        self.assertRegex(
            summary["research_dir"], r"^research/binary-odd-name-.dll-[0-9a-f]{8}$"
        )

    def test_goal_text_replaces_every_line_breaking_character(self):
        for character in ("\n", "\r", "\x1b", "\x7f", "\x85", "\u2028", "\u2029"):
            with self.subTest(character=character):
                self.assertEqual(roulette.goal_text(f"a{character}b"), "a b")

    def test_source_must_be_unambiguous_and_inventoried(self):
        self.store.seed(
            [
                component("one", "network", ["one.dll"]),
                component("empty", patterns=["empty.dll"]),
            ]
        )
        with self.store.transaction():
            self.store.add_record(
                record("one.dll", source="host-b"), self.store.matchers()
            )
        for key, source, message in (
            ("one", None, "several sources"),
            ("one", "host-c", "no recorded locations from"),
            ("empty", None, "no recorded binary locations"),
            ("missing", None, "unknown component"),
        ):
            with self.assertRaisesRegex(roulette.RouletteError, message):
                roulette.build_goal(self.store, key, self.db, source=source)
        self.assertIn(
            "host-b",
            roulette.build_goal(self.store, "one", self.db, source="host-b")[0],
        )

    def test_lab_notes_are_referenced_by_path_not_copied(self):
        notes = self.root / "info.md"
        notes.write_text("account secret-value\n", encoding="utf-8")
        text = roulette.build_goal(self.store, "one", self.db)[0]
        self.assertIn(str(notes.resolve()), text)
        self.assertNotIn("secret-value", text)

    def test_bad_template_is_reported(self):
        template = self.root / "bad.md"
        template.write_text("${nonexistent}", encoding="utf-8")
        with self.assertRaisesRegex(
            roulette.RouletteError, "unknown placeholder: nonexistent"
        ):
            roulette.build_goal(self.store, "one", self.db, template=template)

    def test_cli_goal_refuses_to_overwrite_without_force(self):
        first = self.cli("goal", "one")
        self.assertEqual(first.returncode, 0, first.stderr)
        path = self.root / json.loads(first.stdout)["output"]
        self.assertEqual(path, self.root / "goals" / "one.md")
        path.write_text("edited", encoding="utf-8")
        second = self.cli("goal", "one")
        self.assertEqual(second.returncode, 1)
        self.assertIn("already exists", second.stderr)
        self.assertEqual(path.read_text(encoding="utf-8"), "edited")
        self.assertEqual(self.cli("goal", "one", "--force").returncode, 0)
        self.assertTrue(path.read_text(encoding="utf-8").startswith("/goal "))

    def test_pick_with_goal_writes_the_reserved_components_goal(self):
        result = self.cli("pick", "--family", "network", "--goal")
        self.assertEqual(result.returncode, 0, result.stderr)
        job = json.loads(result.stdout)
        self.assertEqual(job["id"], "one")
        text = (self.root / job["goal"]["output"]).read_text(encoding="utf-8")
        self.assertIn(job["lease_token"], text)

    def test_pick_keeps_the_reservation_visible_when_the_goal_fails(self):
        result = self.cli(
            "pick",
            "--family",
            "network",
            "--goal",
            "--template",
            str(self.root / "absent.md"),
        )
        self.assertEqual(result.returncode, 1)
        job = json.loads(result.stdout)
        self.assertIn("goal_error", job)
        self.assertTrue(job["lease_token"])
        self.assertEqual(self.store.details("one")["status"], "in_progress")


if __name__ == "__main__":
    unittest.main()
