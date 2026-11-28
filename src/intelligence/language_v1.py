"""L1: Language and context preprocessing for NULLYSIS.

Preserves original text and creates a normalized analysis copy.
Does not translate or alter source evidence.
"""

import re
import unicodedata


def normalize_text(text: str) -> dict:
    """Normalize text while preserving the original submission."""

    if not isinstance(text, str):
        raise TypeError("Input must be a string")

    original = text
    normalized = unicodedata.normalize("NFKC", text)

    # Normalize common invisible formatting characters.
    normalized = normalized.replace("\u200b", "")
    normalized = normalized.replace("\ufeff", "")

    # Normalize whitespace without changing word content.
    normalized = re.sub(r"[ \t]+", " ", normalized)
    normalized = re.sub(r"\n{3,}", "\n\n", normalized)
    normalized = normalized.strip()

    return {
        "original_text": original,
        "normalized_text": normalized,
        "original_length": len(original),
        "normalized_length": len(normalized),
        "was_modified": original != normalized,
    }


def detect_scripts(text: str) -> dict:
    """Identify scripts present; this is not language identification."""

    scripts = {
        "LATIN": 0,
        "DEVANAGARI": 0,
        "BENGALI": 0,
        "TAMIL": 0,
        "TELUGU": 0,
        "ARABIC": 0,
        "OTHER": 0,
    }

    for char in text:
        if char.isspace() or not char.isalpha():
            continue

        name = unicodedata.name(char, "")

        if "LATIN" in name:
            scripts["LATIN"] += 1
        elif "DEVANAGARI" in name:
            scripts["DEVANAGARI"] += 1
        elif "BENGALI" in name:
            scripts["BENGALI"] += 1
        elif "TAMIL" in name:
            scripts["TAMIL"] += 1
        elif "TELUGU" in name:
            scripts["TELUGU"] += 1
        elif "ARABIC" in name:
            scripts["ARABIC"] += 1
        else:
            scripts["OTHER"] += 1

    active = {
        name: count for name, count in scripts.items() if count > 0
    }

    return {
        "script_counts": scripts,
        "active_scripts": list(active.keys()),
        "is_mixed_script": len(active) > 1,
        "status": "SCRIPT_ANALYSIS_ONLY",
    }


def analyse_language_input(text: str) -> dict:
    """Run the initial L1 preprocessing pipeline."""

    normalized = normalize_text(text)
    script_info = detect_scripts(normalized["normalized_text"])

    return {
        **normalized,
        **script_info,
        "language": "UNDETERMINED",
        "language_confidence": None,
    }
