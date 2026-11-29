"""User-facing Streamlit checks for the Phase 2 homepage journey."""
import unittest
import os
import tempfile
import json
import base64
import re
import html
from unittest.mock import patch
from pathlib import Path

import streamlit as st
from streamlit.testing.v1 import AppTest
from src.intelligence_v2.ocr import cached_ocr_languages


ROOT = Path(__file__).resolve().parents[1]


def language_selector_key(app):
    keys = {"advisory_language_selector", "header_language_selector"}
    return next(widget.key for widget in app.segmented_control if widget.key in keys)


def reporting_selector_key(app):
    keys = {"advisory_country_selector", "header_country_selector"}
    return next(widget.key for widget in app.selectbox if widget.key in keys)


class ProductAppTests(unittest.TestCase):
    def test_advisory_selection_failure_is_logged_and_does_not_block_startup(self):
        with patch(
            "src.intelligence_v2.ui_presentation.choose_home_advisory",
            side_effect=TypeError("simulated advisory selection failure"),
        ), self.assertLogs(level="ERROR") as captured:
            app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()

        self.assertFalse(app.exception)
        self.assertIsNone(app.session_state["home_advisory"])
        self.assertFalse(app.session_state["home_advisory_panel_dismissed"])
        self.assertTrue(any("Home advisory initialization failed" in row for row in captured.output))
        self.assertTrue(any("Traceback" in row for row in captured.output))
        self.assertTrue(any(button.key == "continue_to_nullysis" for button in app.button))
        self.assertTrue(any("AI ASSESSMENT NOTICE" in item.value for item in app.markdown))

        app.button(key="continue_to_nullysis").click().run()
        self.assertFalse(app.exception)
        self.assertTrue(app.session_state["launch_advisory_dismissed"])
        self.assertFalse(app.session_state["home_advisory_panel_dismissed"])
        self.assertFalse(any(button.key == "continue_to_nullysis" for button in app.button))

    def test_missing_advisory_file_does_not_block_startup(self):
        original_read_text = Path.read_text

        def fail_for_advisory_file(path, *args, **kwargs):
            if path.name == "home_advisories.json":
                raise FileNotFoundError("simulated missing advisory file")
            return original_read_text(path, *args, **kwargs)

        st.cache_data.clear()
        try:
            with patch.object(Path, "read_text", fail_for_advisory_file), self.assertLogs(level="ERROR"):
                app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
            self.assertFalse(app.exception)
            self.assertIsNone(app.session_state["home_advisory"])
        finally:
            st.cache_data.clear()

    def test_continue_retries_advisory_when_startup_fallback_stored_none(self):
        rows = json.loads(
            (ROOT / "data" / "learning" / "home_advisories.json").read_text(encoding="utf-8")
        )["advisories"]
        with patch(
            "src.intelligence_v2.ui_presentation.choose_home_advisory",
            side_effect=[TypeError("transient startup failure"), rows[0]],
        ), self.assertLogs(level="ERROR"):
            app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
            self.assertFalse(app.exception)
            self.assertIsNone(app.session_state["home_advisory"])

            app.button(key="continue_to_nullysis").click().run()

        self.assertFalse(app.exception)
        self.assertEqual(app.session_state["home_advisory"]["id"], rows[0]["id"])
        self.assertTrue(any(rows[0]["heading"] in item.value for item in app.markdown))

    def test_empty_advisory_data_does_not_block_startup(self):
        original_read_text = Path.read_text

        def return_empty_advisories(path, *args, **kwargs):
            if path.name == "home_advisories.json":
                return '{"advisories": []}'
            return original_read_text(path, *args, **kwargs)

        st.cache_data.clear()
        try:
            with patch.object(Path, "read_text", return_empty_advisories):
                app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
            self.assertFalse(app.exception)
            self.assertIsNone(app.session_state["home_advisory"])
            self.assertFalse(app.session_state["home_advisory_panel_dismissed"])
        finally:
            st.cache_data.clear()

    def test_unrelated_startup_errors_are_not_swallowed_by_advisory_fallback(self):
        with patch("streamlit.tabs", side_effect=TypeError("simulated unrelated failure")):
            app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()

        self.assertTrue(app.exception)
        self.assertIn("simulated unrelated failure", str(app.exception[0].message))

    def test_advisory_startup_loads_real_data_and_initializes_the_launch_notice(self):
        data = json.loads((ROOT / "data" / "learning" / "home_advisories.json").read_text(encoding="utf-8"))
        valid_ids = {item["id"] for item in data["advisories"]}

        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60)
        # Legacy sessions used this key for launch-popup dismissal. It must not
        # suppress the separately managed homepage advisory after migration.
        app.session_state["home_advisory_dismissed"] = True
        app.run()

        self.assertFalse(app.exception)
        selected = app.session_state["home_advisory"]
        self.assertIsInstance(selected, dict)
        self.assertIn(selected["id"], valid_ids)
        self.assertFalse(app.session_state["home_advisory_panel_dismissed"])
        self.assertTrue(any(button.key == "continue_to_nullysis" for button in app.button))
        app.button(key="continue_to_nullysis").click().run()
        self.assertFalse(app.exception)
        self.assertTrue(any(selected["heading"] in item.value for item in app.markdown))
        self.assertTrue(any(button.key == "dismiss_home_advisory" for button in app.button))

    def test_launch_popup_localizes_all_content_when_language_changes(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        self.assertFalse(app.exception)
        selected = app.session_state["home_advisory"]
        locale = json.loads((ROOT / "assets" / "locales" / "hi.json").read_text(encoding="utf-8"))
        translations = locale["translations"]

        app.segmented_control(key="advisory_language_selector").select("हिन्दी").run()
        self.assertFalse(app.exception)
        self.assertEqual(app.session_state["ui_language"], "हिन्दी")
        popup = "\n".join(item.value for item in app.markdown if "launch-advisory-watermark" in item.value)
        for source in ("A security note before you continue",
                       "UNDER DEVELOPMENT — AI ASSESSMENT NOTICE",
                       "NULLYSIS is an evolving AI-assisted security tool. Its assessments are probabilistic and may be incomplete or inaccurate. A result should not be treated as a definitive determination that any message, link, or activity is safe or fraudulent. Always verify suspicious activity through official sources.",
                       "India’s official Cyber Crime Helpline", "Official reporting portal"):
            self.assertIn(translations[source], popup)
        self.assertIn("बंद करें", [button.label for button in app.button])
        self.assertIn("NULLYSIS पर आगे बढ़ें", [button.label for button in app.button])

        app.segmented_control(key="advisory_language_selector").select("English").run()
        self.assertFalse(app.exception)
        self.assertEqual(app.session_state["ui_language"], "English")
        popup = "\n".join(item.value for item in app.markdown if "launch-advisory-watermark" in item.value)
        for source in ("A security note before you continue",
                       "UNDER DEVELOPMENT — AI ASSESSMENT NOTICE",
                       "NULLYSIS is an evolving AI-assisted security tool. Its assessments are probabilistic and may be incomplete or inaccurate. A result should not be treated as a definitive determination that any message, link, or activity is safe or fraudulent. Always verify suspicious activity through official sources.",
                       "India’s official Cyber Crime Helpline", "Official reporting portal"):
            self.assertIn(source, popup)
        self.assertIn("Close", [button.label for button in app.button])
        self.assertIn("Continue to NULLYSIS", [button.label for button in app.button])

        app.segmented_control(key="advisory_language_selector").select("हिन्दी").run()
        app.button(key="continue_to_nullysis").click().run()
        self.assertFalse(app.exception)
        home_advisory = html.unescape("\n".join(item.value for item in app.markdown if "security-advisory" in item.value))
        for source in ("SECURITY ADVISORY", selected["category"], selected["heading"],
                       selected["message"], "One useful step", selected["action"]):
            self.assertIn(translations[source], home_advisory)
        self.assertFalse(any(button.key == "continue_to_nullysis" for button in app.button))

        app.segmented_control(key="header_language_selector").select("English").run()
        self.assertFalse(app.exception)
        home_advisory = html.unescape("\n".join(item.value for item in app.markdown if "security-advisory" in item.value))
        for source in ("SECURITY ADVISORY", selected["category"], selected["heading"],
                       selected["message"], "One useful step", selected["action"]):
            self.assertIn(source, home_advisory)

    def test_home_advisory_rotation_displays_all_ten_loaded_entries(self):
        data = json.loads((ROOT / "data" / "learning" / "home_advisories.json").read_text(encoding="utf-8"))
        advisories = data["advisories"]
        self.assertEqual(len(advisories), 10)
        valid_ids = {item["id"] for item in advisories}
        displayed_ids = []

        st.cache_resource.clear()
        try:
            with patch("src.intelligence_v2.ui_presentation.secrets.choice", side_effect=lambda options: options[0]):
                for _ in range(10):
                    app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
                    self.assertFalse(app.exception)
                    selected = app.session_state["home_advisory"]
                    self.assertIn(selected["id"], valid_ids)
                    displayed_ids.append(selected["id"])
                    app.button(key="continue_to_nullysis").click().run()
                    self.assertFalse(app.exception)
                    self.assertTrue(any(selected["heading"] in item.value for item in app.markdown))
        finally:
            st.cache_resource.clear()

        self.assertEqual(len(set(displayed_ids)), 10)
        self.assertEqual(set(displayed_ids), valid_ids)

    def test_hindi_feature_flag_restores_english_only_ui(self):
        with patch.dict(os.environ, {"NULLYSIS_ENABLE_HINDI_UI": "0"}):
            app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        self.assertFalse(app.exception)
        self.assertIn("⌂  Home", [tab.label for tab in app.tabs])
        self.assertFalse({"advisory_language_selector", "header_language_selector"} &
                         {widget.key for widget in app.segmented_control})

    def test_optional_hindi_ui_switches_and_restores_english(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        self.assertFalse(app.exception)
        self.assertEqual(app.segmented_control(key=language_selector_key(app)).value, "English")
        self.assertIn("⌂  Home", [tab.label for tab in app.tabs])
        self.assertTrue(any('alt="NULLYSIS N mark"' in item.value for item in app.markdown))
        self.assertFalse(any("SCAM & DIGITAL-THREAT INTELLIGENCE" in item.value for item in app.markdown))
        self.assertTrue(any("Understand the message." in item.value for item in app.markdown))

        app.button(key="home_start_investigation").click().run()
        app.text_area(key="investigation_message").set_value("Keep this investigation text.").run()
        app.selectbox(key=reporting_selector_key(app)).select("SG").run()
        app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
        self.assertFalse(app.exception)
        self.assertTrue(any('alt="NULLYSIS का N चिह्न"' in item.value for item in app.markdown))
        self.assertTrue(any("संदेश को समझें" in item.value for item in app.markdown))
        self.assertIn("⌕  संदेश की जाँच करें", [tab.label for tab in app.tabs])
        self.assertEqual(app.session_state["main_tabs"], "⌕  संदेश की जाँच करें")
        self.assertEqual(app.text_area(key="investigation_message").value, "Keep this investigation text.")
        self.assertEqual(app.session_state["reporting_country"], "SG")
        app.segmented_control(key=language_selector_key(app)).select("English").run()
        self.assertFalse(app.exception)
        self.assertIn("⌂  Home", [tab.label for tab in app.tabs])
        self.assertEqual(app.session_state["main_tabs"], "⌕  Investigate")
        self.assertEqual(app.text_area(key="investigation_message").value, "Keep this investigation text.")
        self.assertEqual(app.session_state["reporting_country"], "SG")

    def test_advisory_language_country_state_transfer_and_independent_switching(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        self.assertFalse(app.exception)
        self.assertEqual(language_selector_key(app), "advisory_language_selector")
        self.assertEqual(reporting_selector_key(app), "advisory_country_selector")
        app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
        app.selectbox(key=reporting_selector_key(app)).select("SG").run()
        self.assertEqual(app.session_state["ui_language"], "हिन्दी")
        self.assertEqual(app.session_state["reporting_country"], "SG")

        app.button(key="continue_to_nullysis").click().run()
        self.assertFalse(app.exception)
        self.assertEqual(language_selector_key(app), "header_language_selector")
        self.assertEqual(reporting_selector_key(app), "header_country_selector")
        self.assertEqual(app.segmented_control(key=language_selector_key(app)).value, "हिन्दी")
        self.assertEqual(app.selectbox(key=reporting_selector_key(app)).value, "SG")
        self.assertTrue(any("संदेश को समझें" in item.value for item in app.markdown))

        app.segmented_control(key=language_selector_key(app)).select("English").run()
        self.assertEqual(app.session_state["reporting_country"], "SG")
        app.selectbox(key=reporting_selector_key(app)).select("AE").run()
        self.assertEqual(app.session_state["ui_language"], "English")

        for page_label in (
            "⌕  Investigate", "◎  Reporting directory",
            "▤  Learn & Protect", "⌂  Home",
        ):
            app.session_state["main_tabs"] = page_label
            app.run()
            self.assertEqual(app.session_state["reporting_country"], "AE")
            self.assertEqual(app.session_state["ui_language"], "English")

        self.assertEqual(app.selectbox(key=reporting_selector_key(app)).value, "AE")
        self.assertEqual(app.segmented_control(key=language_selector_key(app)).value, "English")
        app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
        self.assertEqual(app.session_state["reporting_country"], "AE")
        app.selectbox(key=reporting_selector_key(app)).select("SG").run()
        self.assertEqual(app.session_state["ui_language"], "हिन्दी")

    def test_default_english_india_selections_survive_advisory_continue(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        self.assertEqual(app.session_state["ui_language"], "English")
        self.assertEqual(app.session_state["reporting_country"], "IN")
        app.button(key="continue_to_nullysis").click().run()
        self.assertFalse(app.exception)
        self.assertEqual(app.segmented_control(key=language_selector_key(app)).value, "English")
        self.assertEqual(app.selectbox(key=reporting_selector_key(app)).value, "IN")
        app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
        self.assertEqual(app.session_state["reporting_country"], "IN")
        app.button(key="header_pinned_india").click().run()
        self.assertEqual(app.session_state["reporting_country"], "IN")

    def test_image_language_choices_keep_stable_modes_in_both_locales(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        choices = (
            ("English", "en", "single"),
            ("Hindi", "hi", "single"),
            ("English + Hindi (Mixed)", "mixed", "mixed"),
            ("Automatic Detection", "auto", "auto"),
        )
        for label, code, mode in choices:
            app.selectbox(key="ocr_language_selector").select(label).run()
            self.assertEqual(app.session_state["ocr_language_mode"], code)
            self.assertEqual(app.session_state["ocr_mode"], mode)

        app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
        app.selectbox(key="ocr_language_selector").select("हिंदी").run()
        self.assertEqual(app.session_state["ocr_language_mode"], "hi")
        self.assertEqual(app.session_state["ocr_mode"], "single")

    def test_evidence_upload_preview_and_remove_control(self):
        fixture = ROOT / "tests" / "fixtures" / "ocr" / "english.png"
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        app.file_uploader[0].set_value((fixture.name, fixture.read_bytes(), "image/png")).run()
        self.assertFalse(app.exception)
        self.assertTrue(any(fixture.name in item.value for item in app.markdown))
        self.assertTrue(any(button.key == "replace_evidence_image" for button in app.button))
        self.assertTrue(any(button.key == "remove_evidence_image" for button in app.button))

        app.button(key="remove_evidence_image").click().run()
        self.assertFalse(app.exception)
        self.assertIsNone(app.file_uploader[0].value)

    def test_hindi_url_reporting_intelligence_and_learning_screens(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=90).run()
        app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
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
                app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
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
                app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
        self.assertFalse(app.exception)
        self.assertTrue(any("मानवीय समीक्षा कंसोल" in item.label for item in app.expander))
        self.assertTrue(any("स्थानीय SQLite भंडारण" in item.value for item in app.warning))

    @unittest.skipUnless("en" in cached_ocr_languages(), "English EasyOCR model is not cached")
    def test_screenshot_upload_extracts_reviewable_text_in_streamlit(self):
        fixture = ROOT / "tests" / "fixtures" / "ocr" / "english.png"
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=120).run()
        app.button(key="home_start_investigation").click().run()
        app.file_uploader[0].set_value((fixture.name, fixture.read_bytes(), "image/png")).run()

        self.assertFalse(any("OCR" in item.label and "option" in item.label.lower() for item in app.expander))
        self.assertEqual(app.session_state["ocr_language_mode"], "auto")
        self.assertFalse(any(item.key == "ocr_allow_model_download" for item in app.checkbox))
        self.assertNotIn(".EasyOCR", "\n".join(item.value for item in app.get("markdown")))
        self.assertEqual(app.session_state["ocr_mode"], "auto")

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
        app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
        app.file_uploader[0].set_value((fixture.name, fixture.read_bytes(), "image/png")).run()
        self.assertEqual(app.session_state["ocr_language_mode"], "auto")
        self.assertEqual(app.session_state["ocr_mode"], "auto")
        extract_button = next(button for button in app.button if button.label == "स्क्रीनशॉट से पाठ निकालें")
        extract_button.click().run()

        self.assertFalse(app.exception)
        extracted = next(area.value for area in app.text_area if area.key == "investigation_message")
        self.assertTrue(extracted.strip())
        self.assertEqual(app.session_state["investigation_source"], "screenshot_ocr")
        self.assertTrue(any("OCR ने यह पाठ" in item.value for item in app.success))
        app.segmented_control(key=language_selector_key(app)).select("English").run()
        self.assertFalse(app.exception)
        self.assertEqual(next(area.value for area in app.text_area if area.key == "investigation_message"), extracted)
        self.assertEqual(app.session_state["main_tabs"], "⌕  Investigate")
        self.assertEqual(app.session_state["ocr_mode"], "auto")

    def test_launch_advisory_country_reporting_ctas_and_dismissal(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        notice = "NULLYSIS is an evolving AI-assisted security tool. Its assessments are probabilistic and may be incomplete or inaccurate. A result should not be treated as a definitive determination that any message, link, or activity is safe or fraudulent. Always verify suspicious activity through official sources."
        self.assertTrue(any(notice in item.value for item in app.markdown))
        self.assertTrue(any("launch-ai-assessment-notice" in item.value for item in app.markdown))
        hindi_app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        hindi_app.segmented_control(key=language_selector_key(hindi_app)).select("हिन्दी").run()
        hindi_notice = "NULLYSIS एक विकसित किया जा रहा AI-आधारित सुरक्षा उपकरण है। इसके आकलन संभावनाओं पर आधारित हैं और अधूरे या गलत हो सकते हैं। किसी भी परिणाम को इस बात का अंतिम प्रमाण न मानें कि कोई संदेश, लिंक या गतिविधि सुरक्षित है या धोखाधड़ीपूर्ण। संदिग्ध गतिविधियों की हमेशा आधिकारिक स्रोतों से पुष्टि करें।"
        self.assertTrue(any("विकासाधीन — AI मूल्यांकन संबंधी सूचना" in item.value for item in hindi_app.markdown))
        self.assertTrue(any(hindi_notice in item.value for item in hindi_app.markdown))
        self.assertFalse(app.exception)
        self.assertEqual(len(app.tabs), 6)
        self.assertIn("Start investigation", [button.label for button in app.button])
        self.assertIn("Scan a URL", [button.label for button in app.button])
        self.assertIn("Continue to NULLYSIS", [button.label for button in app.button])
        self.assertTrue(any("1930" in markdown.value for markdown in app.markdown))
        self.assertTrue(any("cybercrime.gov.in" in markdown.value for markdown in app.markdown))

        app.button(key="continue_to_nullysis").click().run()
        self.assertFalse(app.exception)

        advisory_titles = {
            "A UPI collect request asks you to pay.", "Verify bank KYC warnings independently.",
            "Check the web address before signing in.", "Keep codes and card security details private.",
            "Do not let a threatening call rush you.", "Do not pay a fee to unlock a job.",
            "Verify parcel charges with the delivery company.", "Treat guaranteed returns as a reason to pause.",
            "Find customer support through an official source.", "Verify urgent requests from social accounts.",
        }
        rendered = "\n".join(markdown.value for markdown in app.markdown)
        # The chosen data-driven item appears on the homepage after the launch notice.
        self.assertTrue(any(title in rendered for title in advisory_titles), rendered)
        self.assertEqual(sum(title in rendered for title in advisory_titles), 1)

        for code, country in (("AD", "Andorra"), ("SG", "Singapore"), ("AE", "United Arab Emirates")):
            app.selectbox(key=reporting_selector_key(app)).select(code).run()
            self.assertFalse(app.exception)
            reporting_text = "\n".join(markdown.value for markdown in app.markdown)
            self.assertIn(country, reporting_text)
            if country != "India":
                advisory_reporting = next(
                    markdown.value for markdown in app.markdown
                    if "launch-advisory-reporting" in markdown.value
                )
                self.assertNotIn("cybercrime.gov.in", advisory_reporting)
                self.assertNotIn("1930", advisory_reporting)

        app.button(key="header_pinned_india").click().run()
        self.assertEqual(app.session_state["reporting_country"], "IN")

        app.button(key="dismiss_home_advisory").click().run()
        self.assertTrue(app.session_state["home_advisory_panel_dismissed"])
        self.assertTrue(app.session_state["launch_advisory_dismissed"])
        self.assertFalse(any(title in markdown.value for title in advisory_titles for markdown in app.markdown))

        app.button(key="home_start_investigation").click().run()
        self.assertEqual(app.session_state["main_tabs"], "⌕  Investigate")

    def test_homepage_branding_uses_single_wordmark_and_advisory_n_watermark(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60).run()
        self.assertFalse(app.exception)
        rendered = "\n".join(item.value for item in app.markdown)
        self.assertEqual(rendered.count('class="home-brand-wordmark'), 1)
        self.assertNotIn("DIGITAL SAFETY INTELLIGENCE", rendered)
        self.assertIn('class="launch-advisory-watermark"', rendered)
        self.assertNotIn('<span>NULLYSIS<span class="gold-dot">.', rendered)

        app.button(key="continue_to_nullysis").click().run()
        self.assertFalse(app.exception)
        rendered_after_dismissal = "\n".join(item.value for item in app.markdown)
        self.assertEqual(rendered_after_dismissal.count('class="home-brand-wordmark'), 1)
        self.assertNotIn("DIGITAL SAFETY INTELLIGENCE", rendered_after_dismissal)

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

    def test_similar_results_uses_pattern_research_panel_and_privacy_is_secondary(self):
        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=90).run()
        self.assertTrue(any(expander.label == "Privacy and external lookups" for expander in app.expander))
        app.button(key="home_start_investigation").click().run()
        app.text_area(key="investigation_message").set_value(
            "Your bank account is blocked. Share your OTP now to restore access."
        ).run()
        app.button(key="analyse_investigation").click().run()
        self.assertFalse(app.exception)
        self.assertTrue(any(expander.label == "See Similar Results" for expander in app.expander))
        self.assertIn("Reporting assistance", "\n".join(item.value for item in app.markdown))
        app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
        self.assertFalse(app.exception)
        self.assertTrue(any(expander.label == "मिलते-जुलते परिणाम देखें" for expander in app.expander))

    def test_first_directory_is_inside_investigation_result_in_english_and_hindi(self):
        first_result = {
            "status": "available",
            "teams": [{
                "name": "Indian Computer Emergency Response Team",
                "team": "CERT-In",
                "website": "https://www.cert-in.org.in",
                "email": "info@cert-in.org.in",
                "phone": "+91-11-24368572",
                "contact": "+91-1800-11-4949",
                "source_url": "https://www.first.org/members/teams/",
                "role_note": "Technical incident response listing. This is not a police/cybercrime complaint route unless the national authority says so.",
            }],
        }
        with patch("src.intelligence_v2.reporting.lookup_first_incident_teams", return_value=first_result):
            app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=90).run()
            app.button(key="home_start_investigation").click().run()
            app.text_area(key="investigation_message").set_value(
                "Your monthly statement is ready in the official app. No reply is needed."
            ).run()
            app.button(key="analyse_investigation").click().run()
            self.assertFalse(app.exception)
            self.assertTrue(any(button.key == "check_first_teams" for button in app.button))
            self.assertTrue(any(markdown.value == "#### Technical incident-response teams" for markdown in app.markdown))
            app.button(key="check_first_teams").click().run()
            self.assertFalse(app.exception)
            rendered = "\n".join(markdown.value for markdown in app.markdown)
            self.assertIn("Indian Computer Emergency Response Team", rendered)
            self.assertIn("+91-1800-11-4949", rendered)
            self.assertIn("+91-11-24368572", rendered)
            self.assertIn("info@cert-in.org.in", rendered)
            self.assertIn("https://www.cert-in.org.in", rendered)
            self.assertIn("Reporting assistance", rendered)
            app.segmented_control(key=language_selector_key(app)).select("हिन्दी").run()
            self.assertFalse(app.exception)
            self.assertTrue(any(markdown.value == "#### तकनीकी घटना-प्रतिक्रिया टीमें" for markdown in app.markdown))
            self.assertTrue(any(button.label == "FIRST घटना-प्रतिक्रिया टीमें देखें" for button in app.button))

    def test_risk_meter_type_error_logs_traceback_without_submitted_text(self):
        submitted = "synthetic private OTP 482731 bank-message-marker"
        for language in ("English", "हिन्दी"):
            with self.subTest(language=language):
                with patch("streamlit.html", side_effect=TypeError("injected renderer type mismatch")):
                    with self.assertLogs(level="ERROR") as captured:
                        app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=90).run()
                        if language == "हिन्दी":
                            app.segmented_control(key=language_selector_key(app)).select(language).run()
                        app.button(key="home_start_investigation").click().run()
                        app.text_area(key="investigation_message").set_value(submitted).run()
                        app.button(key="analyse_investigation").click().run()

                self.assertTrue(app.exception)
                logs = "\n".join(captured.output)
                self.assertIn("Risk Meter rendering failed", logs)
                self.assertIn("exception_type=TypeError", logs)
                self.assertIn("st.html(risk_meter)", logs)
                self.assertNotIn(submitted, logs)
                self.assertNotIn("482731", logs)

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

                app.selectbox(key=reporting_selector_key(app)).select("US").run()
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
