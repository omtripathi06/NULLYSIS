import unittest
from pathlib import Path

from src.intelligence_v2.ocr import cached_ocr_languages, language_options

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "ocr"


class OCRCapabilityTests(unittest.TestCase):
    def test_language_options_are_honest_about_cached_models(self):
        choices = language_options()
        self.assertEqual([choice["mode"] for choice in choices], ["auto", "single", "single", "mixed"])
        self.assertTrue(all(set(choice["languages"]).issubset({"en", "hi"}) for choice in choices))
        for choice in choices:
            if choice["source"] == "cached_locally":
                self.assertIn("cached locally", choice["label"])
            else:
                self.assertIn("download required", choice["label"])

    @unittest.skipUnless({"en", "hi"}.issubset(cached_ocr_languages()), "English/Hindi EasyOCR models are not cached")
    def test_actual_screenshot_ocr_for_english_hindi_and_mixed(self):
        import easyocr
        from src.intelligence_v2.ocr import extract_ocr_text
        model_dir = Path.home() / ".EasyOCR" / "model"
        def reader_factory(codes):
            return easyocr.Reader(list(codes), gpu=False, model_storage_directory=str(model_dir), download_enabled=False, verbose=False)
        def read(name, langs, mode):
            return extract_ocr_text((FIXTURES / name).read_bytes(), langs, reader_factory, mode=mode)
        english = read("english.png", ("en",), "single")
        hindi = read("hindi.png", ("hi",), "single")
        mixed = read("mixed_hinglish.png", ("en", "hi"), "mixed")
        self.assertIn("OTP", english)
        self.assertIn("982314", english)
        self.assertIn("rajesh@upi", english)
        self.assertIn("9876543210", english)
        self.assertTrue(any("DEVANAGARI" in __import__("unicodedata").name(c, "") for c in hindi))
        self.assertIn("OTP", mixed)
        self.assertIn("rajesh@upi", mixed)
        self.assertTrue(any("DEVANAGARI" in __import__("unicodedata").name(c, "") for c in mixed))
        # OCR may confuse URL punctuation, so the UI must present the text for review.
        self.assertIn("URL", mixed)


if __name__ == "__main__":
    unittest.main()
