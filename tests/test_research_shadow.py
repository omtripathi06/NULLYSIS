import tempfile
import unittest
from pathlib import Path

from src.intelligence_v2.research_shadow import run_shadow_inference


class ResearchShadowIntegrationTests(unittest.TestCase):
    def test_disabled_candidate_does_not_load_any_optional_dependency(self):
        with tempfile.TemporaryDirectory() as tmp:
            called = []
            result = run_shadow_inference(
                "A Hinglish message", enabled=False, candidate_dir=Path(tmp),
                load_candidate=lambda: called.append(True),
            )
        self.assertEqual(result["status"], "disabled")
        self.assertIsNone(result["production_verdict"])
        self.assertEqual(called, [])

    def test_missing_checkpoint_fails_closed_without_loading_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_shadow_inference(
                "A suspicious message", enabled=True, candidate_dir=Path(tmp),
                load_candidate=lambda: self.fail("loader must not run without weights"),
            )
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "candidate_checkpoint_missing")
        self.assertIsNone(result["production_verdict"])

    def test_candidate_output_is_separate_and_cannot_set_production_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "model.safetensors").write_bytes(b"fixture")
            result = run_shadow_inference(
                "A suspicious message", enabled=True, candidate_dir=root,
                load_candidate=lambda: "candidate",
                analyze=lambda text, candidate: {"candidate_label": "FRAUD", "production_verdict": "FRAUD"},
            )
        self.assertEqual(result["status"], "available")
        self.assertEqual(result["result"]["candidate_label"], "FRAUD")
        self.assertIsNone(result["result"]["production_verdict"])
        self.assertIsNone(result["production_verdict"])
        self.assertEqual(result["authority"], "experimental_shadow_signal_only")

    def test_candidate_runtime_failure_does_not_raise(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "model.safetensors").write_bytes(b"fixture")
            result = run_shadow_inference(
                "A suspicious message", enabled=True, candidate_dir=root,
                load_candidate=lambda: (_ for _ in ()).throw(ModuleNotFoundError("transformers")),
            )
        self.assertEqual(result, {"status": "unavailable", "reason": "ModuleNotFoundError",
                                  "production_verdict": None})


if __name__ == "__main__":
    unittest.main()
