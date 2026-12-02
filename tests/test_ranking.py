import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_roulette import component, record

import roulette


class RankingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "queue.sqlite3"
        self.store = roulette.Store(self.db, create=True)
        self.addCleanup(self.store.close)
        self.store.seed(
            [
                component("one", "network", ["one.dll"], ["rce"]),
                component("two", "storage", ["two.dll"], ["lpe"]),
                component("three", patterns=["three.dll"]),
            ]
        )
        with self.store.transaction():
            for name, source in (
                ("one.dll", "host-a"),
                ("two.dll", "host-b"),
                ("three.dll", "host-a"),
            ):
                self.store.add_record(
                    record(name, source=source), self.store.matchers()
                )

    def result(self, key, rank):
        return {
            "rank": rank,
            "score": 0.8,
            "document": {"id": key, "ranking_schema": roulette.RANKING_SCHEMA},
        }

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, roulette.__file__, "--db", str(self.db), *args],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def test_evidence_is_source_scoped_and_sampled_without_losing_counts(self):
        with self.store.transaction():
            for i in range(6):
                for j in range(3):
                    self.store.add_record(
                        record(
                            "one.dll",
                            content=f"variant{i}".encode(),
                            source="host-a",
                            path=f"C:\\version{i}\\copy{j}\\one.dll",
                        ),
                        self.store.matchers(),
                    )
            self.store.add_record(
                record("one.dll", source="host-b", path=r"C:\private\one.dll"),
                self.store.matchers(),
            )
        rows = list(
            self.store.ranking_candidates(
                source="host-a", family="network", focus="rce"
            )
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["observed_artifact_count"], 7)
        self.assertEqual(len(rows[0]["artifact_samples"]), 3)
        for sample in rows[0]["artifact_samples"]:
            self.assertLessEqual(len(sample["locations"]), 2)
            self.assertTrue(
                all(location["source"] == "host-a" for location in sample["locations"])
            )
        self.assertNotIn("lease_token", rows[0])
        self.assertNotIn("worker", rows[0])
        self.assertEqual(self.store.details("one")["status"], "pending")

    def test_export_excludes_completed_and_live_leases_but_includes_expired_work(self):
        job = self.store.pick("worker", 60, ranking=["one"])
        self.store.finish("one", job["lease_token"], "done")
        self.store.pick("worker", 60, ranking=["two"])
        self.assertEqual(
            [row["id"] for row in self.store.ranking_candidates()], ["three"]
        )
        self.store.db.execute("UPDATE components SET lease_until=0 WHERE id='two'")
        self.assertEqual(
            {row["id"] for row in self.store.ranking_candidates()}, {"two", "three"}
        )
        self.assertEqual(self.store.details("two")["status"], "in_progress")

    def test_catalog_only_does_not_hide_discoveries_in_full_export(self):
        with self.store.transaction():
            self.store.add_record(record("unknown.dll"), self.store.matchers())
        self.assertEqual(len(list(self.store.ranking_candidates())), 4)
        self.assertEqual(len(list(self.store.ranking_candidates(catalog_only=True))), 3)

    def test_ranked_pick_obeys_live_state_filters_and_does_not_fall_back_to_random(
        self,
    ):
        ranking = ["unknown-id", "two", "one"]
        first = self.store.pick("worker-a", 60, source="host-a", ranking=ranking)
        self.assertEqual(first["id"], "one")
        second = self.store.pick("worker-b", 60, ranking=ranking)
        self.assertEqual(second["id"], "two")
        self.assertIsNone(self.store.pick("worker-c", 60, ranking=ranking))
        self.store.finish("one", first["lease_token"], "done")
        self.assertIsNone(self.store.pick("worker-c", 60, ranking=ranking))
        self.assertEqual(self.store.details("three")["status"], "pending")

    def test_cli_export_and_siftrank_result_roundtrip(self):
        candidates = self.root / "candidates.json"
        exported = self.cli("rank-export", str(candidates), "--source", "host-a")
        self.assertEqual(exported.returncode, 0, exported.stderr)
        cards = json.loads(candidates.read_text())
        self.assertEqual(json.loads(exported.stdout)["candidates_exported"], 2)
        result_path = self.root / "ranked.json"
        # SiftRank's output order is not trusted; explicit numeric ranks are used.
        results = [
            {"document": card, "rank": 2 if card["id"] == "one" else 1}
            for card in cards
        ]
        result_path.write_text(json.dumps(results))
        picked = self.cli("pick", "--ranking", str(result_path), "--source", "host-a")
        self.assertEqual(picked.returncode, 0, picked.stderr)
        self.assertEqual(json.loads(picked.stdout)["id"], "three")
        self.assertTrue(json.loads(picked.stdout)["lease_token"])
        original = candidates.read_bytes()
        self.assertEqual(self.cli("rank-export", str(candidates)).returncode, 1)
        self.assertEqual(candidates.read_bytes(), original)

    def test_invalid_rankings_cannot_reserve_work(self):
        good = self.result("one", 1)
        duplicate_id = [good, self.result("one", 2)]
        duplicate_rank = [good, self.result("two", 1)]
        wrong_schema = copy.deepcopy(good)
        wrong_schema["document"].pop("ranking_schema")
        cases = [
            {},
            ["one"],
            [{"rank": 1, "value": "one"}],
            [wrong_schema],
            duplicate_id,
            duplicate_rank,
            [self.result("one", True)],
            [self.result("one", 0)],
        ]
        path = self.root / "ranked.json"
        for value in cases:
            path.write_text(json.dumps(value))
            with self.subTest(value=value), self.assertRaises(roulette.RouletteError):
                roulette.read_ranking(path)
        self.assertEqual(self.store.stats()["states"]["in_progress"], 0)


if __name__ == "__main__":
    unittest.main()
