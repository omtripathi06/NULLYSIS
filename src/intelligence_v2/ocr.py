"""Model-aware OCR language options and mixed-script OCR helpers."""
from pathlib import Path
import unicodedata

from .image_scan import assemble_ocr_lines

MODEL_FILES = {"en": "english_g2.pth", "hi": "devanagari.pth"}


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def cached_ocr_languages(model_dir=None):
    directory = Path(model_dir) if model_dir else Path.home() / ".EasyOCR" / "model"
    return tuple(code for code, filename in MODEL_FILES.items() if _safe_is_file(directory / filename))


def language_options(model_dir=None):
    """Expose honest local/download status for the supported English/Hindi OCR models."""
    cached = cached_ocr_languages(model_dir)
    cached_label = ", ".join({"en": "English", "hi": "Hindi"}[code] for code in cached) or "none"
    def source_for(codes):
        missing = [code for code in codes if code not in cached]
        if missing:
            return "download_required"
        return "cached_locally"
    return [
        {"label": f"Automatic detection (cached locally: {cached_label})" if cached else "Automatic detection (download required)", "mode": "auto",
         "languages": ("en", "hi"), "source": source_for(("en", "hi")) if len(cached) == 2 else ("cached_locally" if cached else "download_required")},
        {"label": f"English ({'cached locally' if 'en' in cached else 'download required'})", "mode": "single",
         "languages": ("en",), "source": source_for(("en",))},
        {"label": f"Hindi ({'cached locally' if 'hi' in cached else 'download required'})", "mode": "single",
         "languages": ("hi",), "source": source_for(("hi",))},
        {"label": f"English + Hindi mixed ({'cached locally' if {'en', 'hi'}.issubset(cached) else 'download required'})", "mode": "mixed",
         "languages": ("en", "hi"), "source": source_for(("en", "hi"))},
    ]


def _script_score(text, language, confidence=0.0):
    chars = [ch for ch in str(text) if ch.isalpha()]
    indic = sum("DEVANAGARI" in unicodedata.name(ch, "") for ch in chars)
    latin = sum("LATIN" in unicodedata.name(ch, "") for ch in chars)
    if language == "hi":
        return 1.5 if chars and indic / len(chars) >= 0.35 and confidence >= 0.05 else -0.5
    return 0.2 if chars and latin / len(chars) >= 0.5 else 0.0


def _box_iou(a, b):
    try:
        ax = [point[0] for point in a]
        ay = [point[1] for point in a]
        bx = [point[0] for point in b]
        by = [point[1] for point in b]
        left, top = max(min(ax), min(bx)), max(min(ay), min(by))
        right, bottom = min(max(ax), max(bx)), min(max(ay), max(by))
        intersection = max(0, right - left) * max(0, bottom - top)
        union = (max(ax) - min(ax)) * (max(ay) - min(ay)) + (max(bx) - min(bx)) * (max(by) - min(by)) - intersection
        return intersection / union if union > 0 else 0
    except (TypeError, ValueError, IndexError):
        return 0


def merge_language_detections(results):
    """Choose one strongest language-specific recognition per overlapping box."""
    candidates = []
    for language, detections in results:
        for detection in detections or []:
            if len(detection) < 3 or not isinstance(detection[1], str):
                continue
            score = float(detection[2]) + _script_score(detection[1], language, float(detection[2]))
            duplicate_index = next((i for i, item in enumerate(candidates) if _box_iou(item[0][0], detection[0]) >= 0.45), None)
            candidate = (detection, language, score)
            if duplicate_index is None:
                candidates.append(candidate)
            elif score > candidates[duplicate_index][2]:
                candidates[duplicate_index] = candidate
    return [item[0] for item in candidates]


def extract_ocr_text(image_bytes, languages, reader_factory, mode="single"):
    """OCR image bytes using cached/download-enabled EasyOCR readers from caller."""
    languages = tuple(languages)
    if mode == "mixed" and len(languages) > 1:
        detections = []
        for language in languages:
            reader = reader_factory((language,))
            detections.append((language, reader.readtext(image_bytes, detail=1, paragraph=False, decoder="greedy")))
        # Mixed-script secondary passes often give lower confidence for one
        # script; keep those candidates for user review instead of dropping
        # the entire non-dominant-language line.
        return assemble_ocr_lines(merge_language_detections(detections), minimum_confidence=0.05)
    if mode == "auto" and len(languages) > 1:
        combined = reader_factory(languages).readtext(image_bytes, detail=1, paragraph=False, decoder="greedy")
        results = []
        has_devanagari = any(any("DEVANAGARI" in unicodedata.name(ch, "") for ch in row[1]) for row in combined)
        has_latin = any(any("LATIN" in unicodedata.name(ch, "") for ch in row[1]) for row in combined)
        for row in combined:
            script = "hi" if any("DEVANAGARI" in unicodedata.name(ch, "") for ch in row[1]) else "en"
            results.append((script, [row]))
        if "hi" in languages and not has_devanagari:
            results.append(("hi", reader_factory(("hi",)).readtext(image_bytes, detail=1, paragraph=False, decoder="greedy")))
        if "en" in languages and not has_latin:
            results.append(("en", reader_factory(("en",)).readtext(image_bytes, detail=1, paragraph=False, decoder="greedy")))
        return assemble_ocr_lines(merge_language_detections(results), minimum_confidence=0.05)
    reader = reader_factory(languages)
    return assemble_ocr_lines(reader.readtext(image_bytes, detail=1, paragraph=False, decoder="greedy"))
