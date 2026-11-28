import unittest
from pathlib import Path

from src.intelligence_v2 import reporting

ROOT = Path(__file__).resolve().parents[2]


class DataCoverageTests(unittest.TestCase):
    def test_roster_and_explicit_contact_coverage_are_countable(self):
        rows = reporting.load_country_directory()
        self.assertEqual(len(rows), 249)
        verified = [r for r in rows.values() if r.get("coverage_status") == "verified_national_route"]
        self.assertEqual(len(verified), 5)
        self.assertEqual(sum(bool(r["complaint_website"].get("value")) for r in verified), 5)
        self.assertEqual(sum(bool(r["cybercrime_fraud_helpline"].get("value")) for r in verified), 4)
        self.assertEqual(sum(bool(r["official_reporting_email"].get("value")) for r in verified), 0)
        self.assertTrue(all(r.get("source_url") and r.get("verification_date") for r in verified))

    def test_technical_directory_is_separate_and_guides_have_sources(self):
        rows = reporting.load_country_directory()
        technical = [c for r in rows.values() for c in r.get("technical_response_contacts", [])]
        self.assertGreater(len(technical), 0)
        self.assertTrue(all(c.get("contact_type") == "national_technical_incident_response" for c in technical))
        self.assertTrue(all("not independently verified" in c.get("source", "").lower() for c in technical))
        guides = __import__("json").loads((ROOT / "data/learning/safety_guides.json").read_text(encoding="utf-8"))["guides"]
        self.assertGreaterEqual(len(guides), 10)
        for guide in guides:
            self.assertTrue(guide.get("how_it_works"), guide["id"])
            self.assertTrue(guide.get("warning_signs"), guide["id"])
            self.assertTrue(guide.get("prevent"), guide["id"])
            self.assertTrue(guide.get("if_happened"), guide["id"])
            self.assertTrue(guide.get("sources"), guide["id"])
            self.assertTrue(all(s["url"].startswith("https://") for s in guide["sources"]))


if __name__ == "__main__":
    unittest.main()
