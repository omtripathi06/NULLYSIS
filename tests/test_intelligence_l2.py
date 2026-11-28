import unittest
from src.intelligence.entities import extract_indicators
from src.intelligence.schemas import IntelligenceCase
from src.intelligence.resolver import run_l2

class TestL2(unittest.TestCase):
    def test_extracts_indicators(self):
        data = extract_indicators(
            "Visit https://example.com/pay, email help@example.com, "
            "call +91 9876543210, UPI abc@okaxis"
        )
        self.assertEqual(data["urls"][0]["hostname"], "example.com")
        self.assertTrue(data["emails"])
        self.assertTrue(data["phones"])
        self.assertTrue(data["upi_ids"])

    def test_empty_case(self):
        case = IntelligenceCase(original_text="Hello there")
        layer = run_l2(case, enable_threat_feeds=False)
        self.assertEqual(layer.layer_id, "L2_ENTITY_BRAND_INTELLIGENCE")
        self.assertEqual(layer.status, "completed")

if __name__ == "__main__":
    unittest.main()
