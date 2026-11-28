import unittest
from src.intelligence.language import analyse_language_input

class LanguageTests(unittest.TestCase):
    def test_hinglish_and_script_detection(self):
        result = analyse_language_input("Your account band ho jayega, please verify now.")
        self.assertEqual(result["language"], "HINGLISH")
        self.assertIn("LATIN", result["active_scripts"])

    def test_devanagari_detection(self):
        result = analyse_language_input("आपका बैंक खाता आज बंद हो जाएगा।")
        self.assertEqual(result["language"], "HINDI")
        self.assertIn("DEVANAGARI", result["active_scripts"])

    def test_normalization_preserves_original(self):
        text = "  Aapka\u200b account  "
        result = analyse_language_input(text)
        self.assertEqual(result["original_text"], text)
        self.assertNotIn("\u200b", result["normalized_text"])

if __name__ == "__main__": unittest.main()
