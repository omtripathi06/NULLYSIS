import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.build_nullsyis_dedicated_dataset import deduplicate, normalized, record
from scripts.train_nullsyis_dedicated import metrics
import joblib


class DedicatedTrainingDataTests(unittest.TestCase):
    def test_benign_false_alarm_rate_uses_benign_support(self):
        result = metrics(["BENIGN", "BENIGN", "SPAM", "FRAUD"],
                         ["BENIGN", "FRAUD", "SPAM", "FRAUD"])
        self.assertEqual(result["benign_false_alarm_rate"], 0.5)

    def test_subgroup_macro_f1_uses_classes_present_in_truth(self):
        result = metrics(["FRAUD", "FRAUD"], ["FRAUD", "BENIGN"])
        self.assertEqual(result["macro_f1_scope"], ["FRAUD"])
        self.assertAlmostEqual(result["macro_f1"], 2 / 3)

    def test_candidate_bundle_runs_without_replacing_production_engine(self):
        path = ROOT / "models/candidates/nullsyis_three_class_candidate.joblib"
        if not path.is_file():
            self.skipTest("optional non-production candidate is intentionally excluded from deployment")
        bundle = joblib.load(path)
        self.assertEqual(bundle["labels"], ["BENIGN", "SPAM", "FRAUD"])
        features = bundle["vectorizer"].transform(["Hi, ghar aa jao, dinner ready hai"])
        self.assertIn(bundle["classifier"].predict(features)[0], bundle["labels"])
        self.assertEqual(bundle["scope"], "BENIGN/SPAM/FRAUD source labels only; not a replacement for five-verdict L1-L7 decisions")

    def test_taxonomy_rejects_unsupported_five_class_labels(self):
        self.assertIsNone(record("some text", "SUSPICIOUS", "test", "unknown"))
        self.assertIsNone(record("some text", "INSUFFICIENT EVIDENCE", "test", "unknown"))

    def test_normalization_handles_unicode_case_and_spacing(self):
        self.assertEqual(normalized("  ＢＡＮＫ   Alert! "), "bank alert")

    def test_duplicate_split_priority_and_conflicting_labels_are_handled(self):
        rows = [
            record("Your package is ready for pickup today", "BENIGN", "source-a", "ham", split="train"),
            record("Your package is ready for pickup today", "BENIGN", "source-b", "ham", split="test"),
            record("Your package is ready for pickup today", "FRAUD", "source-c", "scam", split="val"),
            record("A completely unique message with multiple words", "SPAM", "source-a", "spam", split="train"),
        ]
        kept, audit = deduplicate(rows)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["label"], "SPAM")
        self.assertEqual(audit["conflicting_label_groups_dropped"], 1)

    def test_same_label_duplicate_keeps_heldout_test_record(self):
        rows = [
            record("A recurring but harmless reminder to call tomorrow", "BENIGN", "source-a", "ham", split="train"),
            record("A recurring but harmless reminder to call tomorrow", "BENIGN", "source-b", "ham", split="test"),
        ]
        kept, _ = deduplicate(rows)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["split"], "test")
