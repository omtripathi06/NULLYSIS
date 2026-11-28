import unicodedata, re
try:
    from langdetect import detect, LangDetectException
except Exception:
    detect = None
    LangDetectException = Exception

SCRIPT_RANGES = {
 "Devanagari":(0x0900,0x097F), "Bengali":(0x0980,0x09FF), "Gurmukhi":(0x0A00,0x0A7F),
 "Gujarati":(0x0A80,0x0AFF), "Oriya":(0x0B00,0x0B7F), "Tamil":(0x0B80,0x0BFF),
 "Telugu":(0x0C00,0x0C7F), "Kannada":(0x0C80,0x0CFF), "Malayalam":(0x0D00,0x0D7F),
 "Latin":(0x0041,0x024F), "Arabic":(0x0600,0x06FF)
}
def analyse(text):
    original = text or ""
    norm = unicodedata.normalize("NFKC", original)
    norm = "".join(ch for ch in norm if unicodedata.category(ch) != "Cf")
    counts = {}
    for ch in original:
        cp = ord(ch)
        for name,(lo,hi) in SCRIPT_RANGES.items():
            if lo <= cp <= hi: counts[name] = counts.get(name,0)+1; break
    scripts = sorted(counts, key=counts.get, reverse=True)
    lang, lang_status = None, "unavailable"
    if detect and len(norm.strip()) >= 24:
        try: lang, lang_status = detect(norm), "detected"
        except LangDetectException: lang_status = "uncertain"
    # Language ID is particularly unreliable for short Romanized Hindi and
    # code-mixed SMS. Use transparent lexical hints only as a labelled fallback.
    tokens = set(re.findall(r"[a-z]+", norm.casefold()))
    roman_hindi = {"aapka", "aapki", "hai", "hain", "karo", "kripya", "turant", "paise", "paisa", "bhejo", "khata", "band", "ho", "jayega", "mat", "nahi", "abhi", "karna", "liye", "bhejiye", "kijiye", "raha"}
    hindi_hits = tokens & roman_hindi
    latin_present = any("LATIN" in unicodedata.name(ch, "") for ch in norm)
    indic_present = any(lo <= ord(ch) <= hi for ch in norm for lo, hi in SCRIPT_RANGES.values() if lo >= 0x0600)
    if hindi_hits and latin_present:
        lang = "hinglish" if indic_present else "romanized_hindi_or_hinglish"
        lang_status = "lexical_hint"
    elif indic_present and lang is None:
        lang = "indic_script_language_unresolved"
        lang_status = "script_only"
    mixed = len([x for x in scripts if counts[x] >= 2]) > 1
    obfuscations = []
    if norm != original: obfuscations.append("unicode_or_invisible_character_normalization")
    if re.search(r"(?:\b\w\s){3,}\w\b", norm): obfuscations.append("spaced_character_pattern")
    if re.search(r"[|!0-9]", norm): obfuscations.append("possible_leetspeak_characters")
    return {"language":lang,"language_status":lang_status,"scripts":scripts,"script_counts":counts,
            "code_mixed_script":mixed,"original_text":original,"normalized_text":norm,
            "obfuscation_signals":obfuscations,
            "evidence_spans":[{"start":m.start(),"end":m.end(),"text":m.group(0),"type":"normalized_obfuscation"} for m in re.finditer(r"\u200b|\ufeff|[|!0-9]", original)],
            "note":"Language identification is probabilistic; short/code-mixed text may be unresolved."}
