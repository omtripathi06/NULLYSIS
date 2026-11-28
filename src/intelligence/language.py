"""L1: Initial multilingual language intelligence for NULLYSIS."""

import re
import unicodedata


HINDI_MARKERS = {
    "aap", "aapka", "aapki", "hai", "hain", "ho", "hoga",
    "hogi", "jayega", "jaayega", "karo", "karna", "krna",
    "band", "khata", "khata", "paise", "paisa", "bhejo",
    "abhi", "nahi", "mat", "liye", "wala", "wali",
    "milega", "milega", "khulega", "jama", "nikalo",
    "tum", "tumhara", "mera", "apna", "turant",
}

ENGLISH_MARKERS = {
    "your", "you", "will", "have", "has", "the", "account",
    "blocked", "block", "today", "please", "verify", "update",
    "click", "link", "payment", "receive", "send", "dear",
    "immediately", "kindly", "is", "are", "for", "to",
}


def normalize_text(text: str) -> dict:
    if not isinstance(text, str):
        raise TypeError("Input must be a string")

    normalized = unicodedata.normalize("NFKC", text)
    normalized = normalized.replace("\u200b", "").replace("\ufeff", "")
    normalized = re.sub(r"[ \t]+", " ", normalized)
    normalized = re.sub(r"\n{3,}", "\n\n", normalized).strip()

    return {
        "original_text": text,
        "normalized_text": normalized,
        "original_length": len(text),
        "normalized_length": len(normalized),
        "was_modified": text != normalized,
    }


def detect_scripts(text: str) -> dict:
    scripts = {}

    for char in text:
        if not char.isalpha():
            continue

        name = unicodedata.name(char, "UNKNOWN")
        if "LATIN" in name:
            script = "LATIN"
        elif "DEVANAGARI" in name:
            script = "DEVANAGARI"
        elif "BENGALI" in name:
            script = "BENGALI"
        elif "TAMIL" in name:
            script = "TAMIL"
        elif "TELUGU" in name:
            script = "TELUGU"
        elif "ARABIC" in name:
            script = "ARABIC"
        else:
            script = "OTHER"

        scripts[script] = scripts.get(script, 0) + 1

    return {
        "script_counts": scripts,
        "active_scripts": list(scripts.keys()),
        "is_mixed_script": len(scripts) > 1,
    }


def detect_language(text: str, script_info: dict) -> dict:
    if not text.strip():
        return {"language": "UNDETERMINED", "confidence": None}

    if "DEVANAGARI" in script_info["active_scripts"]:
        if "LATIN" in script_info["active_scripts"]:
            return {"language": "MIXED_HINDI", "confidence": 0.90}
        return {"language": "HINDI", "confidence": 0.95}

    if "LATIN" not in script_info["active_scripts"]:
        return {"language": "UNDETERMINED", "confidence": None}

    words = set(re.findall(r"[a-z]+", text.lower()))

    hindi_hits = words & HINDI_MARKERS
    english_hits = words & ENGLISH_MARKERS

    if hindi_hits and english_hits:
        return {"language": "HINGLISH", "confidence": 0.85}

    if hindi_hits:
        return {"language": "ROMANIZED_HINDI", "confidence": 0.80}

    if len(english_hits) >= 2:
        return {"language": "ENGLISH", "confidence": 0.75}

    return {"language": "UNDETERMINED", "confidence": None}


def analyse_language_input(text: str) -> dict:
    normalized = normalize_text(text)
    script_info = detect_scripts(normalized["normalized_text"])
    language_info = detect_language(
        normalized["normalized_text"], script_info
    )

    return {
        **normalized,
        **script_info,
        **language_info,
    }
