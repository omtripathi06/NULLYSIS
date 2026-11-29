import json
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from src.intelligence_v2 import reporting
from src.intelligence_v2.pipeline import analyze
from src.intelligence_v2.ui_presentation import (
    choose_home_advisory, official_reporting_search_url,
    reporting_presentation, risk_intelligence_payload, risk_meter_html,
)

ROOT = Path(__file__).resolve().parents[1]


class ProductPresentationTests(unittest.TestCase):
    def test_official_search_link_is_encoded_and_country_specific(self):
        url = official_reporting_search_url("Singapore & Islands")
        self.assertEqual(urlsplit(url).scheme, "https")
        self.assertEqual(urlsplit(url).netloc, "www.google.com")
        query = parse_qs(urlsplit(url).query)["q"][0]
        self.assertEqual(query, "Singapore & Islands official government police cybercrime scam reporting service")

    def test_verified_routes_and_first_contacts_remain_separate(self):
        india = reporting.find_reporting_options("IN")
        direct = reporting_presentation("India", india)
        self.assertEqual(direct["kind"], "verified_citizen_route")
        self.assertEqual(direct["route"]["contact"], "1930")
        self.assertIn("India", parse_qs(urlsplit(direct["search_url"]).query)["q"][0])

        technical = {"status": "available", "teams": [{
            "name": "Example National CSIRT", "phone": "+65 6000 0000",
            "source_url": "https://www.first.org/members/teams/",
        }]}
        fallback = reporting_presentation("Singapore", reporting.find_reporting_options("SG"), technical)
        self.assertEqual(fallback["kind"], "official_search_fallback")
        query = parse_qs(urlsplit(fallback["search_url"]).query)["q"][0]
        self.assertEqual(query, "Singapore official government police cybercrime scam reporting service")
        self.assertEqual(fallback["teams"][0]["name"], "Example National CSIRT")
        self.assertEqual(fallback["technical_heading"], "Technical Incident Response Team")
        self.assertIn("not necessarily police", fallback["technical_note"])
        self.assertNotIn("routes", fallback)

        no_team = reporting_presentation("Singapore", reporting.find_reporting_options("SG"), {"status": "unavailable"})
        self.assertEqual(no_team["teams"], [])
        self.assertTrue(no_team["search_url"].startswith("https://www.google.com/search?"))

    def test_risk_index_uses_existing_severity_and_honors_uncertainty(self):
        def report_with(l3=None, l2=None):
            return type("Report", (), {"layers": {
                "L3": type("Layer", (), {"findings": [l3 or {}]})(),
                "L2": type("Layer", (), {"findings": [l2 or {}]})(),
            }})()

        cases = [("BENIGN", "low", "Low", 20), ("SPAM", "low", "Low", 20),
                 ("SUSPICIOUS", "elevated", "Elevated", 60), ("FRAUD", "high", "High", 80)]
        for verdict, severity, expected, index in cases:
            payload = risk_intelligence_payload({"verdict": verdict, "severity": severity, "summary": "Existing decision summary."}, report_with())
            self.assertEqual(payload["level"], expected)
            self.assertEqual(payload["index_score"], index)
            self.assertIn("Existing decision summary", payload["reason"])
        insufficient = risk_intelligence_payload({"verdict": "INSUFFICIENT EVIDENCE", "severity": "unknown", "summary": "Not enough evidence."}, report_with())
        self.assertIsNone(insufficient["level"])
        self.assertIsNone(insufficient["active_index"])
        self.assertIsNone(insufficient["index_score"])
        html = risk_meter_html(insufficient)
        self.assertIn("Not assigned", html)
        self.assertIn("Not assigned / 100", html)
        self.assertIn("not a fraud probability", html)
        self.assertNotIn("margin", html.lower())
        self.assertEqual(html.count("class=\"risk-band"), 5)

    def test_result_presentation_omits_model_internals_and_maps_short_category(self):
        report = type("Report", (), {"layers": {"L3": type("Layer", (), {"findings": [{
            "intents": [{"intent": "share_otp_pin", "matched_spans": ["share your OTP"]}],
            "tactics": [{"tactic": "urgency"}],
        }]})(), "L2": type("Layer", (), {"findings": [{"urls": ["https://example.invalid"]}]})()}})()
        payload = risk_intelligence_payload({
            "verdict": "FRAUD", "severity": "high", "summary": "Coercive request detected.",
            "model_signals": [{"head": "scamshield_intent", "prediction": "Legitimate / Benign"}],
        }, report)
        self.assertEqual(payload["category"], "OTP / credential scam")
        self.assertEqual(payload["index_score"], 80)
        html = risk_meter_html(payload)
        self.assertNotIn("scamshield_intent", html)
        self.assertNotIn("margin", html.lower())
        self.assertIn("Risk Index", html)
        self.assertIn("80/100", html)
        self.assertIn("not a fraud probability", html)

    def test_reporting_data_cannot_change_existing_risk_or_index(self):
        text = "Your account will be blocked today. Share your OTP now."
        baseline = None
        for country in ("IN", "AD", "SG", "AE"):
            report = analyze(text, country=country, enable_network=False)
            presentation = risk_intelligence_payload(report.risk, report)
            current = (report.risk["verdict"], report.risk["severity"], presentation["index_score"],
                       presentation["category"], presentation["reason"])
            baseline = current if baseline is None else baseline
            self.assertEqual(current, baseline)

    def test_requested_country_searches_and_verified_route_coverage(self):
        for code, name in (("IN", "India"), ("AD", "Andorra"), ("SG", "Singapore"), ("AE", "United Arab Emirates")):
            options = reporting.find_reporting_options(code)
            view = reporting_presentation(name, options, {"status": "available", "teams": [{
                "name": f"{code} National CSIRT", "phone": "+000 123", "source_url": "https://www.first.org/members/teams/"
            }]})
            query = parse_qs(urlsplit(view["search_url"]).query)["q"][0]
            self.assertIn(name, query)
            if code == "IN":
                self.assertEqual(view["kind"], "verified_citizen_route")
                self.assertEqual(view["route"]["contact"], "1930")
            else:
                self.assertEqual(view["kind"], "official_search_fallback")
                self.assertEqual(view["teams"][0]["name"], f"{code} National CSIRT")
                self.assertIn("not necessarily police", view["technical_note"])

    def test_ten_home_advisories_are_rotatable_and_cover_mandated_topics(self):
        data = json.loads((ROOT / "data/learning/home_advisories.json").read_text(encoding="utf-8"))
        advisories = data["advisories"]
        self.assertEqual(len(advisories), 10)
        self.assertEqual(len({item["id"] for item in advisories}), 10)
        self.assertTrue(all(item.get("category") and item.get("heading") and item.get("message") and item.get("action") for item in advisories))
        self.assertEqual({item["category"] for item in advisories}, {
            "UPI & PAYMENT SCAMS", "BANKING & KYC", "PHISHING & LINKS", "OTP, PIN & CVV",
            "DIGITAL ARREST & IMPERSONATION", "FAKE JOBS", "PARCEL & COURIER SCAMS",
            "INVESTMENT & TRADING SCAMS", "FAKE CUSTOMER CARE", "SOCIAL MEDIA IMPERSONATION",
        })
        self.assertIs(choose_home_advisory(advisories, chooser=lambda items: items[-1]), advisories[-1])
        self.assertIsNot(choose_home_advisory(advisories, chooser=lambda items: items[0], previous_id=advisories[0]["id"]), advisories[0])
        self.assertEqual(choose_home_advisory([], chooser=lambda items: None), None)


if __name__ == "__main__":
    unittest.main()
