"""Contract tests for the optional, presentation-only Hindi translation layer."""
import json
import unittest
import ast
from string import Formatter
from pathlib import Path

from src.presentation.i18n import translate
from src.intelligence_v2.layers.l7_response import respond
from src.intelligence_v2.threat_knowledge import PATTERN_EXPLANATIONS
from src.intelligence_v2.ui_presentation import risk_meter_html


ROOT = Path(__file__).resolve().parents[1]


class UiLocalizationTests(unittest.TestCase):
    def test_english_is_exact_fallback_and_missing_hindi_key_falls_back(self):
        source = "A phrase not in the translation catalog."
        self.assertEqual(translate(source), source)
        self.assertEqual(translate(source, "hi"), source)

    def test_catalog_is_central_and_json_is_well_formed(self):
        resource = ROOT / "assets" / "locales" / "hi.json"
        payload = json.loads(resource.read_text(encoding="utf-8"))
        self.assertEqual(payload["locale"], "hi-IN")
        self.assertIn("⌂  Home", payload["translations"])
        self.assertEqual(translate("⌂  Home", "hi"), "⌂  मुखपृष्ठ")
        self.assertEqual(translate("⌂  Home", "en"), "⌂  Home")

    def test_active_ui_calls_have_central_translations(self):
        catalog = json.loads((ROOT / "assets" / "locales" / "hi.json").read_text(encoding="utf-8"))["translations"]
        required = set()
        for relative, function_name, source_arg in (
            ("app/app.py", "ui_text", 0),
            ("app/review_console.py", "_ui", 1),
        ):
            tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                        and node.func.id == function_name and len(node.args) > source_arg
                        and isinstance(node.args[source_arg], ast.Constant)
                        and isinstance(node.args[source_arg].value, str)):
                    required.add(node.args[source_arg].value)
        self.assertFalse(required - catalog.keys(), sorted(required - catalog.keys()))

    def test_all_dynamic_guide_advisory_pattern_and_response_copy_is_localized(self):
        catalog = json.loads((ROOT / "assets" / "locales" / "hi.json").read_text(encoding="utf-8"))["translations"]
        guides = json.loads((ROOT / "data" / "learning" / "safety_guides.json").read_text(encoding="utf-8"))["guides"]
        for guide in guides:
            for value in (guide["title"], guide["how_it_works"], guide["prevent"],
                          guide["if_happened"], *guide["warning_signs"]):
                self.assertTrue(catalog.get(value), f"Guide text lacks Hindi translation: {value[:80]}")

        advisories = json.loads((ROOT / "data" / "learning" / "home_advisories.json").read_text(encoding="utf-8"))
        for advisory in advisories["advisories"]:
            for key in ("category", "heading", "message", "action"):
                self.assertTrue(catalog.get(advisory[key]), f"Advisory field lacks Hindi translation: {advisory[key]}")

        for verdict in ("BENIGN", "SPAM", "SUSPICIOUS", "FRAUD", "INSUFFICIENT EVIDENCE"):
            self.assertTrue(catalog.get(verdict), f"Verdict lacks Hindi label: {verdict}")
        for explanation in PATTERN_EXPLANATIONS.values():
            self.assertTrue(catalog.get(explanation), f"Threat pattern explanation lacks Hindi: {explanation[:80]}")
        for actions in ([], ["clicked_link"], ["entered_credentials"], ["shared_personal_info"],
                        ["shared_payment_details"], ["shared_otp"], ["shared_upi_pin"],
                        ["installed_apk"], ["paid_money"]):
            for step in respond({"severity": "high"}, {}, actions, "IN")["recommended_steps"]:
                self.assertTrue(catalog.get(step), f"Incident-response guidance lacks Hindi: {step[:80]}")

        directory = json.loads((ROOT / "data" / "reporting" / "country_directory.json").read_text(encoding="utf-8"))
        for country in directory["countries"]:
            method = country.get("reporting_method")
            if method:
                self.assertTrue(catalog.get(method), f"Country reporting instruction lacks Hindi: {method}")

    def test_hindi_risk_meter_is_presentation_only_and_protects_identifiers(self):
        payload = {"level": "High", "active_index": 3, "index_score": 80}
        html = risk_meter_html(payload, translate=lambda value: translate(value, "hi"))
        self.assertIn("जोखिम सूचकांक", html)
        self.assertIn("80/100", html)
        self.assertIn("यह संभावना प्रतिशत नहीं है।", html)
        self.assertEqual(translate("https://cybercrime.gov.in/", "hi"), "https://cybercrime.gov.in/")
        self.assertEqual(translate("1930", "hi"), "1930")
        self.assertEqual(payload["index_score"], 80)

    def test_translation_templates_preserve_format_placeholders(self):
        catalog = json.loads((ROOT / "assets" / "locales" / "hi.json").read_text(encoding="utf-8"))["translations"]
        for source, translated in catalog.items():
            if "{" not in source:
                continue
            source_fields = [field for _, field, _, _ in Formatter().parse(source) if field]
            translated_fields = [field for _, field, _, _ in Formatter().parse(translated) if field]
            self.assertCountEqual(source_fields, translated_fields, source)

    def test_dynamic_error_translation_keeps_technical_value_verbatim(self):
        source = "The scan could not complete (TimeoutError). No page content was executed."
        translated = translate(source, "hi")
        self.assertNotEqual(translated, source)
        self.assertIn("TimeoutError", translated)


if __name__ == "__main__":
    unittest.main()
