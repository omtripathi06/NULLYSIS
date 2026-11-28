import re
from .http_utils import get_json

DOMAIN_RE = re.compile(r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

def lookup_domain(domain):
    host = (domain or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not DOMAIN_RE.fullmatch(host):
        return {"status": "INVALID_INPUT", "source": "RDAP", "domain": host}
    try:
        data, code = get_json(f"https://rdap.org/domain/{host}")
        events = [{"action": x.get("eventAction"), "date": x.get("eventDate")}
                  for x in data.get("events", [])]
        return {
            "status": "OK", "http_status": code, "source": "RDAP",
            "domain": data.get("ldhName", host), "events": events,
            "status_codes": data.get("status", []),
            "nameservers": [x.get("ldhName") for x in data.get("nameservers", []) if x.get("ldhName")],
            "verification_status": "EXTRACTED"
        }
    except Exception as exc:
        return {"status": "SOURCE_UNAVAILABLE", "source": "RDAP",
                "domain": host, "error": str(exc)}
