"""Public threat-context lookup kept separate from message evidence."""
from datetime import datetime, timezone
import hashlib
import re
import threading
import time

import requests
from .reporting import country_record

GDELT_ARTICLES_URL = "https://api.gdeltproject.org/api/v2/doc/doc"
REQUEST_TIMEOUT = 6
MAX_RESULTS = 8
_RATE_LOCK = threading.Lock()
_LAST_REQUEST_AT = 0.0
PATTERN_SEARCH_TERMS = {
    "share_otp_pin": '"OTP" scam OR "one-time password" fraud',
    "credential_harvest": '"credential theft" phishing OR "password phishing"',
    "verify_kyc": '"KYC" phishing OR "account suspension" scam',
    "transfer_money": '"payment diversion" scam OR "payment fraud"',
    "advance_fee": '"advance fee" scam OR "task scam" fraud',
    "click_link": 'phishing campaign malicious link',
    "install_app": '"malicious app" scam OR "Android malware" campaign',
}
PATTERN_EXPLANATIONS = {
    "share_otp_pin": "Some impersonation scams ask for a one-time code or PIN to authorize a login, payment or account takeover. Legitimate support should not ask you to disclose a one-time code.",
    "credential_harvest": "Credential phishing directs a person to disclose a password or login detail, often through an impersonation message or lookalike sign-in page.",
    "verify_kyc": "KYC-themed scams impersonate a bank, wallet or government service and use account-blocking pressure to solicit identity or login information.",
    "transfer_money": "Payment-diversion scams pressure a person to send money or approve a payment, sometimes through a fake support or refund process.",
    "advance_fee": "Advance-fee and task scams promise a reward, job or release of funds, then ask for an upfront payment or repeated deposits.",
    "click_link": "Phishing messages use a link to redirect a person to a deceptive page or harmful download. The link alone does not prove the page is malicious.",
    "install_app": "App-install scams can use sideloaded packages to request broad device permissions or expose financial and account data.",
}


def patterns_from_report(report):
    """Return generic engine pattern labels; never use raw message/indicator text."""
    if report is None:
        return []
    patterns = set()
    l3 = report.layers["L3"].findings[0] if "L3" in report.layers else {}
    for intent in l3.get("intents", []):
        if intent.get("intent") in PATTERN_SEARCH_TERMS:
            patterns.add(intent["intent"])
    for finding in l3.get("behaviour_signals", []):
        signal = finding.get("signal", "")
        if signal == "upfront_fee_or_release_condition":
            patterns.add("advance_fee")
        elif signal == "specific_recurring_earnings_for_simple_tasks":
            patterns.add("advance_fee")
    return sorted(patterns)


def _search_query(patterns):
    return " OR ".join(PATTERN_SEARCH_TERMS[p] for p in patterns if p in PATTERN_SEARCH_TERMS)


def _article_date(raw):
    if not raw:
        return None
    for fmt in ("%Y%m%dT%H%M%SZ", "%Y%m%dT%H%M%S"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc).isoformat()
        except (TypeError, ValueError):
            continue
    return None


def _looks_official(domain):
    host = (domain or "").lower().strip(".")
    return bool(host.endswith(".gov") or re.search(r"\.gov\.[a-z]{2}$", host)
                or host.endswith(".police.uk") or host.endswith(".ncsc.gov.uk")
                or host == "cert-in.org.in" or host.endswith(".cert-in.org.in"))


def _headline_kind(title):
    lower = title.casefold()
    if re.search(r"\b(advisory|alert|warning|guidance|recommendation)\b", lower):
        return "official_advisory" if any(token in lower for token in ("advisory", "alert", "warning")) else "general_advice"
    if re.search(r"\b(incident|campaign|attack|breach|victim|arrest|operation)\b", lower):
        return "possible_incident_or_campaign_reporting"
    return "similar_pattern_coverage"


def lookup_public_context(patterns, cache=None, session=None, timeout=REQUEST_TIMEOUT):
    """Search GDELT's public news index for generic patterns, not user text.

    GDELT only supplies titles and indexing timestamps here; summaries therefore
    describe headline relevance and never assert the article's full contents.
    """
    patterns = list(dict.fromkeys(p for p in (patterns or []) if p in PATTERN_SEARCH_TERMS))[:4]
    if not patterns:
        return {"status": "not_applicable", "patterns": [], "explanations": [], "articles": [],
                "message": "No specific scam pattern was detected for public context lookup."}
    query = _search_query(patterns)
    cache_key = "threat_context:" + hashlib.sha256(query.encode("utf-8")).hexdigest()
    if cache:
        try:
            cached = cache.get(cache_key)
            if cached:
                return {**cached, "cache": "hit"}
        except Exception:
            pass
    global _LAST_REQUEST_AT
    if session is None:
        with _RATE_LOCK:
            now = time.monotonic()
            if now - _LAST_REQUEST_AT < 5:
                return {"status": "rate_limited", "patterns": patterns,
                        "explanations": [PATTERN_EXPLANATIONS[p] for p in patterns], "articles": [],
                        "message": "Public research is rate-limited. Try again later; no incident connection can be established."}
            _LAST_REQUEST_AT = now
    params = {"query": query, "mode": "ArtList", "format": "json", "maxrecords": MAX_RESULTS,
              "timespan": "3m", "sort": "DateDesc"}
    try:
        client = session or requests
        response = client.get(GDELT_ARTICLES_URL, params=params, timeout=timeout,
                              headers={"User-Agent": "NULLYSIS/2.0 public threat-context lookup"})
        response.raise_for_status()
        payload = response.json()
        articles = []
        for entry in payload.get("articles", [])[:MAX_RESULTS]:
            title = str(entry.get("title") or "").strip()
            url = str(entry.get("url") or "").strip()
            domain = str(entry.get("domain") or "").strip().lower()
            if not title or not url.startswith("https://") or not domain:
                continue
            published = _article_date(entry.get("seendate"))
            official = _looks_official(domain)
            headline_kind = _headline_kind(title)
            pattern_names = ", ".join(pattern.replace("_", " ") for pattern in patterns)
            source_country = str(entry.get("sourcecountry") or "").upper()
            country_row = country_record(source_country) if source_country else None
            articles.append({
                "title": title[:300], "publisher": domain, "url": url,
                "country": country_row["country"] if country_row else "Not identified by the index",
                "country_code": source_country or None,
                "date": published,
                "date_label": ("Indexed " + published[:10] + " (publisher publication date not supplied)" if published else "Publisher date not supplied"),
                "summary": f"Headline-only summary: this result was indexed for the {pattern_names} pattern. The article body was not fetched, so its reported facts and connection to this case remain unverified.",
                "classification": "official-source coverage" if official else "related public coverage",
                "headline_kind": headline_kind,
                "verified_incident": False,
                "same_campaign_verified": False,
                "source": "GDELT Project news index",
            })
        articles.sort(key=lambda item: item["date"] or "", reverse=True)
        articles.sort(key=lambda item: not item["classification"].startswith("official"))
        result = {"status": "available" if articles else "no_matches", "patterns": patterns,
                  "explanations": [PATTERN_EXPLANATIONS[p] for p in patterns], "articles": articles,
                  "message": "Related coverage is not confirmation that this message is part of the same campaign." if articles else "No matching public articles were returned. This does not mean the message is safe.",
                  "retrieved_at": datetime.now(timezone.utc).isoformat(), "cache": "miss"}
        if cache:
            try:
                # Generic pattern searches only. Never cache raw text or submitted indicators.
                cache.set(cache_key, result, ttl_hours=2)
            except Exception:
                pass
        return result
    except Exception as exc:
        rate_limited = isinstance(exc, requests.HTTPError) and getattr(getattr(exc, "response", None), "status_code", None) == 429
        return {"status": "rate_limited" if rate_limited else "unavailable", "patterns": patterns,
                "explanations": [PATTERN_EXPLANATIONS[p] for p in patterns], "articles": [],
                "message": "Public research is rate-limited. Try again later; no incident connection can be established." if rate_limited else "Public research is temporarily unavailable; no incident connection can be established.",
                "error": type(exc).__name__, "retrieved_at": datetime.now(timezone.utc).isoformat()}
