import re
from urllib.parse import urlparse

URL_RE = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>'"()]+""")
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d ()-]{7,}\d)(?!\w)")
UPI_RE = re.compile(r"(?i)\b[a-z0-9._-]{2,256}@[a-z][a-z0-9.-]{1,63}\b")
DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b")

def _dedupe(items):
    result, seen = [], set()
    for item in items:
        key = item["value"].casefold()
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result

def extract_indicators(text):
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    urls = []
    for match in URL_RE.finditer(text):
        value = match.group(0).rstrip(".,;:!?)]}")
        parsed = urlparse(value if "://" in value else "https://" + value)
        urls.append({"value": value, "hostname": parsed.hostname,
                     "start": match.start(), "end": match.start() + len(value)})
    emails = [{"value": m.group(), "start": m.start(), "end": m.end()} for m in EMAIL_RE.finditer(text)]
    phones = [{"value": m.group(), "start": m.start(), "end": m.end()} for m in PHONE_RE.finditer(text)]
    upis = [{"value": m.group(), "start": m.start(), "end": m.end()} for m in UPI_RE.finditer(text)]
    url_hosts = {x["hostname"].casefold() for x in urls if x.get("hostname")}
    domains = [{"value": m.group().lower(), "start": m.start(), "end": m.end()}
               for m in DOMAIN_RE.finditer(text) if m.group().lower() not in url_hosts]
    return {"urls": _dedupe(urls), "domains": _dedupe(domains),
            "emails": _dedupe(emails), "phones": _dedupe(phones),
            "upi_ids": _dedupe(upis)}
