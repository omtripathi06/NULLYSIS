"""ISO-wide country directory with sourced national routes and safe fallbacks."""
from datetime import datetime, timezone
from functools import lru_cache
import json
from pathlib import Path
import re
import threading
import time
from urllib.parse import urlparse
import xml.etree.ElementTree as ET

import requests

ROOT = Path(__file__).resolve().parents[2]
DIRECTORY_PATH = ROOT / "data" / "reporting" / "country_directory.json"
FIRST_COUNTRIES_SOURCE = "https://api.first.org/data/v1/countries?scope=full"
FIRST_TEAMS_SOURCE = "https://api.first.org/data/v1/teams"
FIRST_CACHE_SECONDS = 24 * 60 * 60
_FIRST_CACHE = {}
_FIRST_LOCK = threading.Lock()


@lru_cache(maxsize=1)
def load_country_directory():
    data = json.loads(DIRECTORY_PATH.read_text(encoding="utf-8"))
    return {row["iso2"]: row for row in data.get("countries", [])}


def country_names():
    return {code: row["country"] for code, row in load_country_directory().items()}


def country_record(country_code):
    code = (country_code or "").upper()
    if code == "UK":
        code = "GB"  # Existing app/session alias; ISO 3166 code is GB.
    return load_country_directory().get(code)


def _route_from_record(row):
    if not row or row.get("coverage_status") != "verified_national_route":
        return []
    agency = row["national_cybercrime_agency"]["value"]
    website = row["complaint_website"]["value"]
    helpline = row["cybercrime_fraud_helpline"]["value"]
    email = row["official_reporting_email"]["value"]
    route = {"name": agency, "contact": helpline, "email": email, "website": website,
             "method": row.get("reporting_method") or "Follow the reporting instructions on the official website.",
             "source": "Official national agency source", "source_url": row.get("source_url"),
             "verified": True, "verification_date": row.get("verification_date")}
    return [route]


def find_reporting_options(country_code, postal_code="", actions=None, session=None, timeout=5):
    """Return maintained verified national routes; never infer missing contacts.

    The postal parameters remain accepted for compatibility with older callers,
    but user-facing flows do not invoke unverified postcode search results.
    """
    row = country_record(country_code)
    if not row:
        return {"status": "unsupported_country", "country": (country_code or "").upper(),
                "area": None, "routes": [], "discovered": [],
                "message": "This code is not in the maintained ISO country roster."}
    routes = _route_from_record(row)
    result = {"status": "available" if routes else "no_verified_national_route",
            "country": row["country"], "country_code": row["iso2"], "area": None,
            "routes": routes, "discovered": [],
            "additional_routes": row.get("additional_routes", []),
            "record": row,
            "message": None if routes else "NULLYSIS has no verified national reporting contact for this country yet. Contact details are not guessed.",
            "source_url": row.get("source_url"), "verification_date": row.get("verification_date")}
    # Backward-compatible optional research output. These snippets are
    # candidates only and the Streamlit product no longer surfaces them.
    postal = (postal_code or "").strip()
    if not postal:
        return result
    if len(postal) > 16 or not re.fullmatch(r"[\w -]+", postal, flags=re.UNICODE):
        result["status"] = "invalid_postal_code"
        result["message"] = "Enter a valid postal code or leave it blank for national routes."
        return result
    client = session or requests
    code = row["iso2"]
    try:
        result["area"] = _postal_area(postal, code, client, timeout)
    except Exception as exc:
        result.setdefault("errors", []).append("postal_lookup:" + type(exc).__name__)
    try:
        result["discovered"] = _discover_official_pages(code, result["area"], set(actions or []), client, timeout)
    except Exception as exc:
        result.setdefault("errors", []).append("agency_search:" + type(exc).__name__)
    if result.get("errors") and not result["discovered"]:
        result["status"] = "partial_or_unavailable"
        result["message"] = "The optional local search was unavailable. National contacts remain shown; no local contact was inferred."
    return result


def lookup_first_incident_teams(country_code, session=None, timeout=6, now=None):
    """Find FIRST-listed technical response teams, never treat them as police.

    FIRST team profiles are published by the teams. This lookup is supplemental
    and does not claim the profile is a government crime-reporting authority.
    """
    code = (country_code or "").upper()
    if code == "UK":
        code = "GB"
    if not country_record(code):
        return {"status": "unsupported_country", "teams": [], "source": FIRST_TEAMS_SOURCE}
    current = now if now is not None else time.time()
    cache_key = (code, "first_public_filtered_v2")
    if session is None:
        with _FIRST_LOCK:
            cached = _FIRST_CACHE.get(cache_key)
            if cached and current - cached[0] < FIRST_CACHE_SECONDS:
                return {**cached[1], "cache": "hit"}
    try:
        client = session or requests
        response = client.get(FIRST_TEAMS_SOURCE, params={"country": code, "scope": "public", "limit": 100},
                              timeout=timeout, headers={"User-Agent": "NULLYSIS/2.0 incident-response directory"})
        response.raise_for_status()
        payload = response.json()
        teams = []
        for item in payload.get("data", []):
            identity = " ".join(str(item.get(k) or "") for k in ("team", "team-full", "host", "team-type"))
            is_response_team = re.search(r"\b(CERT|CSIRT|computer emergency response|incident response|cyber response)\b", identity, re.I)
            is_explicitly_private = re.search(r"\b(private|company|corporate|commercial|vendor)\b", identity, re.I)
            has_public_scope = re.search(r"\b(national|government|govt|ministry|police|public sector)\b", identity, re.I)
            # Don't promote general-purpose companies that merely say their
            # constituency includes national CERTs (for example, Spamhaus).
            if not is_response_team or (is_explicitly_private and not has_public_scope):
                continue
            sites = item.get("website") or []
            if isinstance(sites, str):
                sites = [sites]
            teams.append({"name": item.get("team-full") or item.get("team") or "Incident response team",
                          "team": item.get("team"), "website": next((x for x in sites if str(x).startswith("https://")), None),
                          "email": item.get("email") if isinstance(item.get("email"), str) else None,
                          "phone": next((x for x in item.get("phone", []) if isinstance(x, str) and "fax" not in x.casefold()), None),
                          "contact": item.get("phone-emergency"), "last_modified": item.get("last-modified"),
                          "source": "FIRST public team directory", "source_url": "https://www.first.org/members/teams/",
                          "role_note": "Technical incident response listing. This is not a police/cybercrime complaint route unless the national authority says so."})
            if len(teams) >= 5:
                break
        result = {"status": "available" if teams else "no_listed_teams", "teams": teams,
                  "source": FIRST_TEAMS_SOURCE, "retrieved_at": datetime.now(timezone.utc).isoformat()}
        if session is None:
            with _FIRST_LOCK:
                _FIRST_CACHE[cache_key] = (current, result)
        return result
    except Exception as exc:
        return {"status": "unavailable", "teams": [], "source": FIRST_TEAMS_SOURCE,
                "error": type(exc).__name__, "retrieved_at": datetime.now(timezone.utc).isoformat()}


# Kept for compatibility with existing tests/callers. The app no longer offers
# Bing-snippet-derived local agency contacts because they are not independently
# verified and do not establish local jurisdiction.
POSTAL_LOOKUP_URL = "https://nominatim.openstreetmap.org/search"
SEARCH_URL = "https://www.bing.com/search"
COUNTRIES = country_names()


def _official_domain(host):
    host = (host or "").lower().rstrip(".")
    official_suffix = re.search(r"(?:^|\.)(?:gov|govt|gouv|gob|police|mil|cert|ncsc)(?:\.(?:[a-z]{2}|[a-z]{2}\.[a-z]{2}))$", host)
    return bool(host.endswith(".gov") or official_suffix or host.endswith(".gc.ca"))


def _postal_area(postal_code, country_code, session, timeout):
    response = session.get(POSTAL_LOOKUP_URL, params={"postalcode": postal_code, "country": COUNTRIES[country_code],
        "format": "jsonv2", "addressdetails": 1, "limit": 1}, timeout=timeout,
        headers={"User-Agent": "NULLYSIS/2.0 (user-requested reporting lookup)"})
    response.raise_for_status()
    hits = response.json()
    if not hits:
        return None
    address = hits[0].get("address", {})
    region = address.get("state") or address.get("region") or address.get("county")
    locality = address.get("city") or address.get("town") or address.get("village") or address.get("county")
    return ", ".join(dict.fromkeys(x for x in (locality, region) if x)) or None


def _discover_official_pages(country_code, area, actions, session, timeout):
    topic = "financial fraud reporting" if "paid_money" in actions or "shared_payment_details" in actions else "cybercrime reporting"
    query = f"official {topic} government agency {COUNTRIES[country_code]} {area or ''}".strip()
    response = session.get(SEARCH_URL, params={"q": query, "format": "rss"}, timeout=timeout,
                           headers={"User-Agent": "Mozilla/5.0 NULLYSIS public reporting lookup"})
    response.raise_for_status()
    root = ET.fromstring(response.content)
    candidates = []
    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        url = (item.findtext("link") or "").strip()
        summary = re.sub(r"\s+", " ", (item.findtext("description") or "")).strip()
        if not title or not url.startswith("https://") or not _official_domain(urlparse(url).hostname):
            continue
        candidates.append({"name": title[:180], "contact": None, "website": url,
                           "method": summary[:350] or "Verify details on the linked official-domain page.",
                           "source": "Bing public web search result; not independently verified",
                           "source_url": url, "verified": False})
        if len(candidates) >= 5:
            break
    return candidates
