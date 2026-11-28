import os, requests
from .http_utils import USER_AGENT

API = "https://urlhaus-api.abuse.ch/v1/url/"

def check_url(url, auth_key=None):
    key = auth_key or os.getenv("URLHAUS_AUTH_KEY")
    if not key:
        return {"status": "AUTH_REQUIRED", "source": "URLHAUS",
                "error": "Set URLHAUS_AUTH_KEY to enable lookups."}
    try:
        response = requests.post(API, data={"url": url},
            headers={"User-Agent": USER_AGENT, "Auth-Key": key}, timeout=20)
        response.raise_for_status()
        data = response.json()
        return {"status": "OK", "source": "URLHAUS",
            "query_status": data.get("query_status"), "url": data.get("url"),
            "url_status": data.get("url_status"), "threat": data.get("threat"),
            "tags": data.get("tags") or [], "date_added": data.get("date_added"),
            "blacklists": data.get("blacklists") or {}}
    except Exception as exc:
        return {"status": "SOURCE_UNAVAILABLE", "source": "URLHAUS", "error": str(exc)}
