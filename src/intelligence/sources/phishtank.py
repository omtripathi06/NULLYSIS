import os, requests
from .http_utils import USER_AGENT

API = "https://checkurl.phishtank.com/checkurl/"

def check_url(url, app_key=None):
    key = app_key or os.getenv("PHISHTANK_APP_KEY")
    if not key:
        return {"status": "AUTH_REQUIRED", "source": "PHISHTANK",
                "error": "Set PHISHTANK_APP_KEY to enable lookups."}
    try:
        response = requests.post(API, data={"url": url, "format": "json", "app_key": key},
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"}, timeout=20)
        response.raise_for_status()
        result = response.json().get("results", {})
        return {"status": "OK", "source": "PHISHTANK",
            "in_database": bool(result.get("in_database")),
            "verified": result.get("verified"), "valid": result.get("valid"),
            "phish_id": result.get("phish_id"), "submission_time": result.get("submission_time"),
            "target": result.get("target")}
    except Exception as exc:
        return {"status": "SOURCE_UNAVAILABLE", "source": "PHISHTANK", "error": str(exc)}
