"""User-facing Streamlit checks for the Phase 2 homepage journey."""
import unittest
import os
import tempfile
import json
import base64
import re
from unittest.mock import patch
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from streamlit.testing.v1 import AppTest
from src.intelligence_v2.ocr import cached_ocr_languages


ROOT = Path(__file__).resolve().parents[1]


class ProductAppTests(unittest.TestCase):
    def test_hindi_feature_flag_restores_english_only_ui(self):
        with patch.dict(os.environ, {"NULLYSIS_ENABLE_HINDI_UI": "0"}):
            app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        self.assertFalse(app.exception)
        self.assertIn("⌂  Home", [tab.label for tab in app.tabs])
        self.assertNotIn("ui_language", [widget.key for widget in app.selectbox])

    def test_optional_hindi_ui_switches_and_restores_english(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        self.assertFalse(app.exception)
        self.assertEqual(app.selectbox(key="ui_language").value, "English")
        self.assertIn("⌂  Home", [tab.label for tab in app.tabs])

        app.button(key="home_start_investigation").click().run()
        app.text_area(key="investigation_message").set_value("Keep this investigation text.").run()
        app.selectbox(key="reporting_country").select("SG").run()
        app.selectbox(key="ui_language").select("हिन्दी").run()
        self.assertFalse(app.exception)
        self.assertIn("⌕  संदेश की जाँच करें", [tab.label for tab in app.tabs])
        self.assertEqual(app.session_state["main_tabs"], "⌕  संदेश की जाँच करें")
        self.assertEqual(app.text_area(key="investigation_message").value, "Keep this investigation text.")
        self.assertEqual(app.session_state["reporting_country"], "SG")

        app.selectbox(key="ui_language").select("English").run()
        self.assertFalse(app.exception)
        self.assertIn("⌂  Home", [tab.label for tab in app.tabs])
        self.assertEqual(app.session_state["main_tabs"], "⌕  Investigate")
        self.assertEqual(app.text_area(key="investigation_message").value, "Keep this investigation text.")
        self.assertEqual(app.session_state["reporting_country"], "SG")

    def test_hindi_url_reporting_intelligence_and_learning_screens(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=90).run()
        app.selectbox(key="ui_language").select("हिन्दी").run()
        self.assertFalse(app.exception)
        network_markup = next(item.value for item in app.markdown if '<img class="threat-network-illustration"' in item.value)
        encoded_svg = re.search(r'src="data:image/svg\+xml;base64,([^\"]+)"', network_markup).group(1)
        localized_svg = base64.b64decode(encoded_svg).decode("utf-8")
        self.assertIn("संदिग्ध लिंक", localized_svg)
        self.assertIn("नकली पहचान", localized_svg)
        self.assertNotIn("GLOBAL SCAM &amp; PHISHING INTELLIGENCE", localized_svg)

        app.session_state["main_tabs"] = "↗  URL की जाँच करें"
        app.run()
        self.assertTrue(any("URL की जाँच करें" in item.value for item in app.markdown if item.value.startswith("### ")))
        app.text_input(key="standalone_url").set_value("http://127.0.0.1")
        app.get("form_submit_button")[0].click().run()
        self.assertFalse(app.exception)
        self.assertTrue(any("निजी या आरक्षित पते" in item.value for item in app.warning))

        app.session_state["main_tabs"] = "◎  शिकायत निर्देशिका"
        app.run()
        self.assertTrue(any("आधिकारिक शिकायत संपर्क" in item.value for item in app.markdown))

        app.session_state["main_tabs"] = "◈  वैश्विक खतरा जानकारी"
        app.run()
        self.assertTrue(any("वैश्विक खतरा जानकारी" in item.value for item in app.markdown))

        app.session_state["main_tabs"] = "▤  सीखें और सुरक्षित रहें"
        app.run()
        self.assertTrue(any("फ़िशिंग और नकली लिंक" in item.label for item in app.expander))
        self.assertTrue(any("अचानक आया संदेश" in item.value for item in app.markdown))
        self.assertFalse(app.exception)

    def test_all_five_verdicts_render_in_hindi_without_changing_result_values(self):
        summaries = {
            "BENIGN": "No harmful request was established in the supplied text; this does not authenticate the sender.",
            "SPAM": "The text resembles unsolicited or promotional messaging; this is distinct from a fraud finding.",
            "SUSPICIOUS": "Concerning language or actions need independent verification; fraud is not established.",
            "FRAUD": "A source scam-pattern classification, verified threat-feed match or strongly coercive harmful-action pattern was detected. Sender identity is not established.",
            "INSUFFICIENT EVIDENCE": "Available evidence is not enough to classify this message reliably.",
        }
        hindi_labels = {
            "BENIGN": "हानिरहित", "SPAM": "अनचाहा संदेश", "SUSPICIOUS": "संदिग्ध",
            "FRAUD": "धोखाधड़ी", "INSUFFICIENT EVIDENCE": "पर्याप्त प्रमाण नहीं",
        }

        def fake_investigation(**kwargs):
            verdict = kwargs["text"].split(":", 1)[0]
            severity = {"BENIGN": "low", "SPAM": "low", "SUSPICIOUS": "elevated",
                        "FRAUD": "high", "INSUFFICIENT EVIDENCE": "unknown"}[verdict]
            return {
                "status": "ok",
                "analysis": {
                    "analysis_id": f"ui-test-{verdict}",
                    "layers": {"L3": {"layer": "L3", "findings": [{"intents": []}]}},
                    "risk": {"verdict": verdict, "severity": severity, "summary": summaries[verdict],
                             "observed_evidence": []},
                    "response": {"country": "IN", "recommended_steps": ["Next safety step."]},
                },
                "model_signals": {"production_unified": {"heads": {}}},
            }

        with patch("src.intelligence_v2.service.run_investigation", side_effect=fake_investigation):
            for verdict, hindi_label in hindi_labels.items():
                app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=90).run()
                app.button(key="home_start_investigation").click().run()
                app.selectbox(key="ui_language").select("हिन्दी").run()
                app.text_area(key="investigation_message").set_value(f"{verdict}: test display only").run()
                app.button(key="analyse_investigation").click().run()
                self.assertFalse(app.exception)
                self.assertTrue(any(item.value == f"## {hindi_label}" for item in app.markdown))
                self.assertTrue(any("जोखिम सूचकांक" in item.value for item in app.html))
                self.assertEqual(app.session_state["last_investigation"]["report"].risk["verdict"], verdict)

    def test_optional_reviewer_console_uses_the_shared_hindi_catalog(self):
        with tempfile.TemporaryDirectory(dir=ROOT, prefix="review_locale_test_") as tmp:
            with patch.dict(os.environ, {
                "NULLYSIS_ENABLE_REVIEWER_CONSOLE": "1",
                "NULLYSIS_HUMAN_REVIEW_DB_PATH": str(Path(tmp) / "review.sqlite"),
            }):
                app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
                app.selectbox(key="ui_language").select("हिन्दी").run()
        self.assertFalse(app.exception)
        self.assertTrue(any("मानवीय समीक्षा कंसोल" in item.label for item in app.expander))
        self.assertTrue(any("स्थानीय SQLite भंडारण" in item.value for item in app.warning))

    @unittest.skipUnless("en" in cached_ocr_languages(), "English EasyOCR model is not cached")
    def test_screenshot_upload_extracts_reviewable_text_in_streamlit(self):
        fixture = ROOT / "tests" / "fixtures" / "ocr" / "english.png"
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=120).run()
        app.button(key="home_start_investigation").click().run()
        app.file_uploader[0].set_value((fixture.name, fixture.read_bytes(), "image/png")).run()

        next(button for button in app.button if button.label == "Extract text from screenshot").click().run()

        self.assertFalse(app.exception)
        extracted = next(area.value for area in app.text_area if area.key == "investigation_message")
        self.assertIn("OTP", extracted)
        self.assertIn("982314", extracted)
        self.assertEqual(app.session_state["investigation_source"], "screenshot_ocr")
        self.assertTrue(any("OCR extracted this text locally" in item.value for item in app.success))

    @unittest.skipUnless("hi" in cached_ocr_languages(), "Hindi EasyOCR model is not cached")
    def test_hindi_screenshot_ocr_workflow_keeps_extracted_evidence_original(self):
        fixture = ROOT / "tests" / "fixtures" / "ocr" / "hindi.png"
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=120).run()
        app.button(key="home_start_investigation").click().run()
        app.selectbox(key="ui_language").select("हिन्दी").run()
        app.file_uploader[0].set_value((fixture.name, fixture.read_bytes(), "image/png")).run()

        language = app.selectbox(key="ocr_language")
        requested = next(value for value in language.options if str(value).startswith("हिंदी (") and "मिश्रित" not in str(value))
        language.select(requested).run()
        extract_button = next(button for button in app.button if button.label == "स्क्रीनशॉट से पाठ निकालें")
        extract_button.click().run()

        self.assertFalse(app.exception)
        extracted = next(area.value for area in app.text_area if area.key == "investigation_message")
        self.assertTrue(extracted.strip())
        self.assertEqual(app.session_state["investigation_source"], "screenshot_ocr")
        self.assertTrue(any("OCR ने यह पाठ" in item.value for item in app.success))
        app.selectbox(key="ui_language").select("English").run()
        self.assertFalse(app.exception)
        self.assertEqual(next(area.value for area in app.text_area if area.key == "investigation_message"), extracted)
        self.assertEqual(app.session_state["main_tabs"], "⌕  Investigate")
        self.assertEqual(app.session_state["ocr_language"], "Hindi (cached locally)")

    def test_home_advisory_country_reporting_ctas_and_dismissal(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        self.assertFalse(app.exception)
        self.assertEqual(len(app.tabs), 6)
        self.assertIn("Start investigation", [button.label for button in app.button])
        self.assertIn("Scan a URL", [button.label for button in app.button])
        self.assertTrue(any("1930" in markdown.value for markdown in app.markdown))
        self.assertTrue(any("cybercrime.gov.in" in markdown.value for markdown in app.markdown))

        advisory_titles = {
            "Read the full address before you tap", "Keep one-time codes to yourself",
            "A collect request asks you to pay", "Do not pay to unlock a job",
            "Do not install an APK from a message", "Verify KYC warnings independently",
            "Check delivery fees at the source", "Treat guaranteed returns as a warning",
            "Confirm changed payment details by phone", "Keep the original evidence",
        }
        rendered = "\n".join(markdown.value for markdown in app.markdown)
        # The chosen item is data-driven; assert a single configured advisory is shown.
        self.assertTrue(any(title in rendered for title in advisory_titles), rendered)

        for code, country in (("AD", "Andorra"), ("SG", "Singapore"), ("AE", "United Arab Emirates")):
            app.selectbox(key="reporting_country").select(code).run()
            self.assertFalse(app.exception)
            self.assertTrue(any("official cybercrime reporting authority" in caption.value.lower() for caption in app.caption))
            search_link = next(link for link in app.get("link_button") if link.label == "Search official reporting options")
            query = parse_qs(urlsplit(search_link.url).query)["q"][0]
            self.assertIn(country, query)

        app.button(key="pinned_india").click().run()
        self.assertEqual(app.session_state["reporting_country"], "IN")

        app.button(key="dismiss_home_advisory").click().run()
        self.assertTrue(app.session_state["home_advisory_dismissed"])
        self.assertFalse(any("SECURITY ADVISORY" in markdown.value for markdown in app.markdown))

        app.button(key="home_start_investigation").click().run()
        self.assertEqual(app.session_state["main_tabs"], "⌕  Investigate")

    def test_investigation_result_shows_only_customer_risk_and_reporting(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=90).run()
        app.button(key="home_start_investigation").click().run()
        app.text_area(key="investigation_message").set_value(
            "Your monthly statement is ready in the official app. No reply is needed."
        ).run()
        next(button for button in app.button if button.label.startswith("Analyse Message")).click().run()
        self.assertFalse(app.exception)
        rendered = "\n".join(item.value for item in app.markdown)
        rendered_html = "\n".join(item.value for item in app.get("html"))
        self.assertIn("Risk Index", rendered_html)
        self.assertIn("Reporting assistance", rendered)
        self.assertIn("India cybercrime helpline", rendered)
        self.assertFalse(any(expander.label == "Sources and limitations" for expander in app.expander))
        self.assertNotIn("scamshield_intent", rendered_html)
        self.assertNotIn("margin", rendered_html.lower())
        self.assertFalse(app.dataframe)

    def test_private_url_scan_renders_blocked_finding_without_app_error(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=90).run()
        app.button(key="home_scan_url").click().run()
        # Keep the form input and submit in one AppTest interaction so the
        # form applies its pending value, as a browser does on Enter/click.
        app.text_input(key="standalone_url").set_value("http://127.0.0.1")
        app.get("form_submit_button")[0].click().run()
        self.assertFalse(app.exception)
        self.assertEqual(app.session_state["standalone_url_scan_report"]["dns"]["status"],
                         "blocked_private_or_reserved")
        self.assertTrue(any("private or reserved address" in item.value.lower() for item in app.warning))

    def test_result_survives_feedback_interaction_and_country_switch_without_reanalysis(self):
        with tempfile.TemporaryDirectory(dir=ROOT, prefix="feedback_test_") as tmp:
            queue_path = Path(tmp) / "review_queue.jsonl"
            with patch.dict(os.environ, {"NULLYSIS_FEEDBACK_QUEUE_PATH": str(queue_path),
                                         "NULLYSIS_ENABLE_FEEDBACK_QUEUE": "1"}):
                app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=90).run()
                app.button(key="home_start_investigation").click().run()
                app.text_area(key="investigation_message").set_value(
                    "Your monthly statement is ready in the official app. No reply is needed."
                ).run()
                next(button for button in app.button if button.label.startswith("Analyse Message")).click().run()
                self.assertFalse(app.exception)
                original_result = next(markdown.value for markdown in app.markdown
                                       if markdown.value.startswith("## "))
                self.assertFalse(queue_path.exists(), "Analysis alone must not persist the message")

                app.selectbox(key="reporting_country").select("US").run()
                self.assertFalse(app.exception)
                self.assertEqual(next(markdown.value for markdown in app.markdown
                                      if markdown.value.startswith("## ")), original_result)
                self.assertTrue(any("United States" in markdown.value for markdown in app.markdown))

                app.checkbox(key="feedback_consent").check().run()
                self.assertFalse(queue_path.exists(), "Consent alone must not submit a sample")
                app.button(key="feedback_submit").click().run()
                self.assertFalse(app.exception)
                self.assertTrue(queue_path.exists())
                queued = json.loads(queue_path.read_text(encoding="utf-8").strip())
                self.assertEqual(queued["review_status"], "pending_review")
                self.assertIsNone(queued["human_label"])
                self.assertFalse(queued["promotion_eligible"])
                self.assertTrue(any("queued as pending review" in item.value.lower()
                                    for item in app.success))

                app.button(key="feedback_withdraw").click().run()
                self.assertFalse(app.exception)
                self.assertEqual(queue_path.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
