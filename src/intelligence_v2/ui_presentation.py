"""Customer-facing presentation helpers; these do not change detection logic."""

from html import escape
import secrets
from urllib.parse import urlencode

RISK_LEVELS = ("Low", "Moderate", "Elevated", "High", "Critical")
_SEVERITY_TO_LEVEL = {
    "low": "Low",
    "moderate": "Moderate",
    "elevated": "Elevated",
    "high": "High",
    "critical": "Critical",
}
_SEVERITY_TO_INDEX = {"Low": 20, "Moderate": 40, "Elevated": 60, "High": 80, "Critical": 100}
_INTENT_LABELS = {
    "share_otp_pin": "OTP / credential scam",
    "credential_harvest": "Credential phishing",
    "transfer_money": "Payment request",
    "advance_fee": "Upfront-fee request",
    "click_link": "Suspicious link",
    "install_app": "App installation request",
    "verify_kyc": "Banking / KYC request",
    "share_personal_info": "Identity-detail request",
}


def official_reporting_search_url(country_name):
    """Build a country-specific search link without asserting a contact."""
    country = str(country_name or "").strip()
    if not country:
        country = "your country"
    query = f"{country} official government police cybercrime scam reporting service"
    return "https://www.google.com/search?" + urlencode({"q": query})


def choose_home_advisory(advisories, chooser=None, previous_id=None):
    """Choose one advisory, avoiding the previous choice when possible."""
    options = list(advisories or [])
    if not options:
        return None
    if previous_id and len(options) > 1:
        alternatives = [item for item in options if item.get("id") != previous_id]
        if alternatives:
            options = alternatives
    return (chooser or secrets.choice)(options)


def reporting_presentation(country_name, options, first_result=None):
    """Separate verified citizen routes from supplemental technical contacts."""
    options = options or {}
    country = country_name or options.get("country") or "your country"
    search_url = official_reporting_search_url(country)
    routes = options.get("routes") or []
    if routes:
        return {"kind": "verified_citizen_route", "route": routes[0], "teams": [],
                "country": country, "search_url": search_url}
    first_result = first_result or {}
    teams = first_result.get("teams", []) if first_result.get("status") == "available" else []
    return {
        "kind": "official_search_fallback",
        "country": country,
        "teams": teams,
        "technical_heading": "Technical Incident Response Team",
        "technical_note": "These are FIRST-listed technical response contacts. They are not necessarily police or citizen complaint services.",
        "search_url": search_url,
        "first_status": first_result.get("status", "not_checked"),
    }


def _layer_findings(report, layer_key):
    layers = getattr(report, "layers", {}) if report is not None else {}
    layer = layers.get(layer_key, {}) if hasattr(layers, "get") else {}
    findings = getattr(layer, "findings", None)
    if findings is None and isinstance(layer, dict):
        findings = layer.get("findings", [])
    return findings or []


def risk_intelligence_payload(risk, report):
    """Present existing severity as an ordinal index, never a probability."""
    risk = risk or {}
    verdict = str(risk.get("verdict", "INSUFFICIENT EVIDENCE")).upper()
    severity = str(risk.get("severity", "unknown")).lower()
    level = _SEVERITY_TO_LEVEL.get(severity)
    if verdict == "INSUFFICIENT EVIDENCE" or level is None:
        level = None
        active_index = None
        index_score = None
    else:
        active_index = RISK_LEVELS.index(level)
        index_score = _SEVERITY_TO_INDEX[level]

    summary = risk.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        summary = "The available analysis does not provide a clear explanation."
    summary = summary.strip().split(". ", 1)[0].rstrip(".")
    if len(summary) > 220:
        summary = summary[:217].rsplit(" ", 1)[0].rstrip(" ,;:") + "…"

    category = None
    l3 = _layer_findings(report, "L3")
    for item in l3[:1]:
        for intent in item.get("intents", []):
            label = _INTENT_LABELS.get(intent.get("intent"))
            if label:
                category = label
                break
        if category:
            break
    if not category:
        category = {"BENIGN": "Routine message", "SPAM": "Promotional message",
                    "SUSPICIOUS": "Unverified message", "FRAUD": "Potential scam",
                    "INSUFFICIENT EVIDENCE": "Unclear message"}.get(verdict, "Unclear message")

    return {
        "level": level,
        "active_index": active_index,
        "index_score": index_score,
        "reason": summary.strip(),
        "category": category,
    }


def risk_meter_html(payload, translate=None):
    """Accessible five-band meter with an ordinal index, not a probability."""
    translate = translate or (lambda value: value)
    level = payload.get("level")
    active_index = payload.get("active_index")
    level_text = level or "Not assigned"
    segments = []
    for index, label in enumerate(RISK_LEVELS):
        active = active_index is not None and index <= active_index
        classes = "risk-band is-active" if active else "risk-band"
        segments.append(
            f'<div class="{classes}" aria-hidden="true"><span>{escape(translate(label))}</span></div>'
        )
    score = payload.get("index_score")
    score_text = f"{score}/100" if score is not None else f"{translate('Not assigned')} / 100"
    aria = f"{translate('Risk level')} {translate(level_text)}. {translate('Risk index')} {score_text}. {translate('This is not a probability.')}"
    return (
        f'<section class="risk-intelligence" aria-label="{escape(translate("Risk meter"))}">'
        f'<div class="risk-intelligence-head"><div><div class="risk-eyebrow">{escape(translate("EVIDENCE-BASED RISK"))}</div>'
        f'<div class="risk-level-label">{escape(translate(level_text))}</div></div>'
        f'<div class="risk-index"><span>{escape(translate("Risk Index"))}</span><strong>{escape(score_text)}</strong></div></div>'
        f'<div class="risk-meter" role="img" aria-label="{escape(aria)}">{"".join(segments)}</div>'
        f'<p class="risk-footnote">{escape(translate("Ordinal index from the existing risk severity. It is not a fraud probability."))}</p>'
        '</section>'
    )
