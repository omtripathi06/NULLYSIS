import json
import unittest
from pathlib import Path

from scripts.intelligence_lab.generate_corpus import LABELS
from scripts.intelligence_lab.run_benchmark import _metrics

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "data" / "evaluation" / "intelligence_lab"


class IntelligenceLabTests(unittest.TestCase):
    def test_generated_corpus_is_balanced_unique_and_group_isolated(self):
        manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["validation"]["valid"])
        self.assertGreaterEqual(manifest["validation"]["n"], 10_000)
        self.assertEqual(set(manifest["validation"]["class_counts"]), set(LABELS))
        rows = {
            split: [json.loads(line) for line in (CORPUS / f"{split}.jsonl").read_text(encoding="utf-8").splitlines()]
            for split in ("development", "validation", "test")
        }
        for split, records in rows.items():
            self.assertTrue(records)
            self.assertTrue(all(row["source_type"] == "synthetic" for row in records))
            self.assertEqual(len({row["id"] for row in records}), len(records))
        group_sets = [{row["split_group"] for row in rows[split]} for split in rows]
        self.assertFalse(group_sets[0] & group_sets[1])
        self.assertFalse(group_sets[0] & group_sets[2])
        self.assertFalse(group_sets[1] & group_sets[2])

    def test_empty_subgroup_metrics_are_explicit(self):
        result = _metrics([], [])
        self.assertEqual(result["n"], 0)
        self.assertIsNone(result["accuracy"])
        self.assertEqual(result["status"], "no_records_in_subgroup")


if __name__ == "__main__":
    unittest.main()
