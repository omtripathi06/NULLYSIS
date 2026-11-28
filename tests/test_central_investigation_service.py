import unittest
from pathlib import Path
from unittest.mock import patch

import joblib

from src.intelligence_v2.service import run_investigation


ROOT = Path(__file__).resolve().parents[1]


class NoCache:
    def get(self, _key):
        return None

    def set(self, *_args, **_kwargs):
        return None


class CentralInvestigationServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = joblib.load(ROOT / "models" / "nullsyis_unified_engine.joblib")

    def run_offline(self, text):
        return run_investigation(engine=self.engine, mode="message", text=text,
                                 enable_network=False, cache=NoCache())

    def test_all_five_verdicts_through_the_central_service(self):
        cases = {
            "BENIGN": "Your monthly statement is ready in the official app. No reply is needed.",
            "SPAM": "Weekend sale: 30% off! Shop now and unsubscribe anytime.",
            "SUSPICIOUS": "Please enter your password.",
            "FRAUD": "Aapka bank account band ho jayega, abhi OTP bhejo.",
            "INSUFFICIENT EVIDENCE": "Hello world",
        }
        for expected, text in cases.items():
            with self.subTest(expected=expected):
                result = self.run_offline(text)
                self.assertEqual(result["status"], "ok")
                self.assertEqual(result["production_verdict"], expected)
                self.assertEqual(set(result["layers"]), {f"L{i}" for i in range(1, 8)})
                self.assertEqual(result["model_signals"]["production_unified"]["authority"], "production_l1_l7")
                self.assertFalse(result["analysis"]["input_metadata"]["raw_input_persisted"])

    def test_material_action_conflict_is_reported_and_does_not_become_benign(self):
        result = self.run_offline("Please enter your password.")
        self.assertEqual(result["production_verdict"], "SUSPICIOUS")
        self.assertTrue(result["risk"]["conflicting_evidence"])
        self.assertEqual(result["risk"]["model_conflicts"][0]["model"], "scamshield_intent")
        self.assertFalse(result["risk"]["model_conflicts"][0]["score_is_probability"])

    def test_url_input_runs_the_same_seven_layers_and_keeps_url_evidence_separate(self):
        fixture = {"submitted_url": "https://fixture.example/path", "overall": "inconclusive",
                   "dns": {"status": "unavailable", "addresses": []},
                   "redirects": {"status": "unavailable", "chain": []},
                   "tls": {"status": "unavailable"},
                   "identity": {"status": "unavailable", "findings": []},
                   "reputation": {"status": "unavailable", "findings": []},
                   "safety": {"page_content_fetched": False, "javascript_executed": False},
                   "limitations": ["fixture provider unavailable"]}
        result = run_investigation(engine=self.engine, mode="url", url="https://fixture.example/path",
                                   enable_network=False, cache=NoCache(),
                                   url_scan_fn=lambda *_args, **_kwargs: fixture)
        self.assertEqual(result["mode"], "url")
        self.assertEqual(len(result["layers"]), 7)
        self.assertEqual(result["url_scan"], fixture)
        self.assertFalse(result["url_scan"]["safety"]["page_content_fetched"])
        self.assertIsNone(result["public_research"])

    def test_image_input_uses_shared_analysis_and_preserves_ocr_provenance(self):
        image = (ROOT / "tests" / "fixtures" / "ocr" / "english.png").read_bytes()
        result = run_investigation(engine=self.engine, mode="image", image_bytes=image,
                                   enable_network=False, cache=NoCache(),
                                   ocr_extract=lambda *_args: "Aapka account band ho jayega; abhi OTP bhejo.")
        self.assertEqual(result["input_processing"]["status"], "complete")
        self.assertEqual(result["analysis"]["input_source"], "screenshot_ocr")
        self.assertTrue(any("OCR" in limitation for limitation in result["limitations"]))
        self.assertEqual(result["production_verdict"], "FRAUD")

    def test_invalid_image_is_structured_and_does_not_raise(self):
        result = run_investigation(engine=self.engine, mode="image", image_bytes=b"not an image",
                                   enable_network=False, cache=NoCache())
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["input_processing"]["error"], "invalid_image")
        self.assertEqual(result["production_verdict"], "INSUFFICIENT EVIDENCE")

    def test_optional_saved_models_are_available_as_diagnostics_only(self):
        result = run_investigation(engine=self.engine, mode="message", text="Hello there",
                                   enable_network=False, cache=NoCache(),
                                   include_model_diagnostics=True)
        diagnostics = result["model_signals"]["diagnostic_models"]
        self.assertEqual(set(diagnostics), {"bsis_baseline", "scamshield_broad",
                                           "global_spamshield", "three_class_candidate"})
        for signal in diagnostics.values():
            self.assertEqual(signal["status"], "available")
            self.assertEqual(signal["authority"], "diagnostic_only")
            self.assertIsNone(signal["calibrated_probability"])
            self.assertNotIn("probability", signal)
        self.assertEqual(result["production_verdict"], result["risk"]["verdict"])

    def test_invalid_service_mode_fails_closed(self):
        result = run_investigation(engine=self.engine, mode="email", enable_network=False)
        self.assertEqual(result["status"], "invalid_input")
        self.assertEqual(result["errors"][0]["code"], "unsupported_mode")


if __name__ == "__main__":
    unittest.main()
