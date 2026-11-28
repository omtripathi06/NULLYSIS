"""Input validation for screenshot OCR. Uploaded bytes are never saved here."""
from io import BytesIO
import re

ALLOWED_FORMATS={"PNG","JPEG","WEBP","BMP"}
MAX_IMAGE_BYTES=10*1024*1024
MAX_IMAGE_PIXELS=25_000_000

def validate_image_bytes(data):
    if not data:
        return {"valid":False,"reason":"The uploaded image is empty."}
    if len(data)>MAX_IMAGE_BYTES:
        return {"valid":False,"reason":"Image exceeds the 10 MB size limit."}
    try:
        from PIL import Image, UnidentifiedImageError
        with Image.open(BytesIO(data)) as image:
            image_format=image.format
            width,height=image.size
            if image_format not in ALLOWED_FORMATS:
                return {"valid":False,"reason":"Use a genuine PNG, JPEG, WebP or BMP image."}
            if width<=0 or height<=0 or width*height>MAX_IMAGE_PIXELS:
                return {"valid":False,"reason":"Image dimensions exceed the safe processing limit."}
            image.verify()
        return {"valid":True,"format":image_format,"width":width,"height":height,"bytes":len(data)}
    except Exception as exc:
        return {"valid":False,"reason":"The image could not be decoded safely ("+type(exc).__name__+")."}


def clean_ocr_message_text(lines):
    """Normalize obvious OCR spacing and UI labels without inventing characters."""
    cleaned = []
    seen = set()
    metadata_patterns = [
        r"^\d{1,2}:\d{2}(?:\s?[ap]m)?$",
        r"^(?:india|details|messages?|sms|chat)$",
        r"^(?:sprint|lte|4g|5g|wi-?fi)$",
        r"^\d{1,2}\s?%$",
    ]
    for raw_line in lines or []:
        line = re.sub(r"\s+", " ", str(raw_line)).strip()
        if not line or any(re.fullmatch(p, line, flags=re.IGNORECASE) for p in metadata_patterns):
            continue
        line = re.sub(r"(?i)https?\s*:\s*/\s*/?\s*", "https://", line)
        line = re.sub(r"(?i)\bshort\s+gy\b", "short.gy", line)
        line = re.sub(r"(?i)(https?://)\s+", r"\1", line)
        line = re.sub(r"\s+([,.;:!?%)\]])", r"\1", line)
        line = re.sub(r"([\[(])\s+", r"\1", line)
        if line.lower() not in seen:
            seen.add(line.lower())
            cleaned.append(line)
    return "\n".join(cleaned)


def assemble_ocr_lines(detections, minimum_confidence=0.20):
    """Order EasyOCR boxes into visual lines and clean the resulting text."""
    words = []
    heights = []
    for item in detections or []:
        if len(item) < 3:
            continue
        box, text, confidence = item
        if not isinstance(text, str) or not text.strip() or float(confidence) < minimum_confidence:
            continue
        ys = [point[1] for point in box]
        xs = [point[0] for point in box]
        top, bottom = min(ys), max(ys)
        height = max(1.0, bottom - top)
        heights.append(height)
        words.append({"y": (top + bottom) / 2, "x": min(xs), "height": height, "text": text.strip()})
    if not words:
        return ""
    line_tolerance = max(8.0, sorted(heights)[len(heights) // 2] * 0.65)
    words.sort(key=lambda word: (word["y"], word["x"]))
    grouped = []
    for word in words:
        candidate, distance = None, None
        for line in grouped:
            delta = abs(word["y"] - line["mean_y"])
            if delta <= line_tolerance and (distance is None or delta < distance):
                candidate, distance = line, delta
        if candidate is None:
            grouped.append({"mean_y": word["y"], "items": [word]})
        else:
            candidate["items"].append(word)
            candidate["mean_y"] = sum(item["y"] for item in candidate["items"]) / len(candidate["items"])
    grouped.sort(key=lambda line: line["mean_y"])
    lines = [" ".join(item["text"] for item in sorted(line["items"], key=lambda item: item["x"])) for line in grouped]
    return clean_ocr_message_text(lines)
