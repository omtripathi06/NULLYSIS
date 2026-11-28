"""User-facing Streamlit checks for the Phase 2 homepage journey."""
import unittest
import os
import tempfile
import json
from unittest.mock import patch
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from streamlit.testing.v1 import AppTest
from src.intelligence_v2.ocr import cached_ocr_languages


ROOT = Path(__file__).resolve().parents[1]


class ProductAppTests(unittest.TestCase):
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
