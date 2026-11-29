import re
import sys
import os
import logging
import traceback
import base64
import json
import hashlib
import secrets
import requests
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from html import escape
from urllib.parse import urljoin
PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
import streamlit as st
import joblib
from PIL import Image
from bs4 import BeautifulSoup
from src.intelligence_v2.integration import analyze_with_engine
from src.intelligence_v2.service import run_investigation
from src.intelligence_v2.core.schemas import AnalysisReport
from src.intelligence_v2.image_scan import validate_image_bytes, assemble_ocr_lines
from src.intelligence_v2.ocr import extract_ocr_text
from src.intelligence_v2.url_scan import scan_url, URLScanError
from src.intelligence_v2.core.cache import Cache
from src.intelligence_v2.threat_knowledge import lookup_public_context, patterns_from_report
from src.intelligence_v2.reporting import (country_names, country_record,
    find_reporting_options, lookup_first_incident_teams, FIRST_COUNTRIES_SOURCE)
from src.intelligence_v2.ui_presentation import (choose_home_advisory, official_reporting_search_url,
    reporting_presentation, risk_intelligence_payload, risk_meter_html)
from src.presentation.i18n import translate as translate_ui_text


# =========================================================
# NULLYSIS — DIGITAL SAFETY & GLOBAL THREAT INTELLIGENCE
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]
UNIFIED_MODEL_PATH = PROJECT_ROOT / "models" / "nullsyis_unified_engine.joblib"
BRANDING_DIR = PROJECT_ROOT / "assets" / "branding"
COUNTRY_NAMES = country_names()
COUNTRY_CODES = ["IN"] + sorted(code for code in COUNTRY_NAMES if code != "IN")
OCR_LANGUAGE_LABELS = {
    "auto": "Automatic Detection",
    "en": "English",
    "hi": "Hindi",
    "mixed": "English + Hindi (Mixed)",
}
THRESHOLD = 0.55
SAFETY_GUIDES_PATH = PROJECT_ROOT / "data" / "learning" / "safety_guides.json"
HOME_ADVISORIES_PATH = PROJECT_ROOT / "data" / "learning" / "home_advisories.json"
LOGO_SVG_PATH = BRANDING_DIR / "nullysis_logo.svg"
FAVICON_SVG_PATH = BRANDING_DIR / "favicon.svg"
THREAT_NETWORK_SVG_PATH = BRANDING_DIR / "threat_network.svg"
LOGO_SVG_DATA_URI = "data:image/svg+xml;base64," + base64.b64encode(
    LOGO_SVG_PATH.read_bytes()
).decode("ascii")
THREAT_NETWORK_DATA_URI = "data:image/svg+xml;base64," + base64.b64encode(
    THREAT_NETWORK_SVG_PATH.read_bytes()
).decode("ascii")
INDIA_FLAG_MARKUP = (
    '<svg class="india-flag-mark" viewBox="0 0 36 24" role="img" '
    'aria-label="India flag" xmlns="http://www.w3.org/2000/svg">'
    '<rect width="36" height="8" fill="#FF9933"/>'
    '<rect y="8" width="36" height="8" fill="#FFFFFF"/>'
    '<rect y="16" width="36" height="8" fill="#138808"/>'
    '<circle cx="18" cy="12" r="3.1" fill="none" stroke="#000080" stroke-width=".8"/>'
    '<circle cx="18" cy="12" r=".65" fill="#000080"/>'
    '</svg>'
)
HINDI_UI_ENABLED = os.environ.get("NULLYSIS_ENABLE_HINDI_UI", "1").strip().lower() not in {
    "0", "false", "no", "off"
}
LOGGER = logging.getLogger(__name__)

st.set_page_config(
    page_title=translate_ui_text(
        "NULLYSIS | Global Intelligence",
        "hi" if HINDI_UI_ENABLED and st.session_state.get("ui_language") == "हिन्दी" else "en",
    ),
    page_icon=str(FAVICON_SVG_PATH),
    layout="wide",
    initial_sidebar_state="collapsed"
)

# These are durable application values. Widget state lives under separate keys
# because Streamlit removes state associated with widgets that are temporarily
# unmounted when the launch advisory closes.
st.session_state.setdefault("ui_language", "English")
st.session_state.setdefault("reporting_country", "IN")


def sync_language_selection(widget_key: str) -> None:
    st.session_state["ui_language"] = st.session_state.get(
        widget_key, "English"
    )
    preserve_navigation_after_language_change()


def sync_advisory_language_selection(widget_key: str) -> None:
    """Refresh the entire dialog after changing its locale."""
    sync_language_selection(widget_key)
    # A full rerun rebuilds the dialog's static HTML from the newly selected
    # locale. The dialog remains open because dismissal is stored separately.
    st.rerun()


def sync_country_selection(widget_key: str) -> None:
    st.session_state["reporting_country"] = st.session_state.get(
        widget_key, "IN"
    )


def select_india(widget_key: str) -> None:
    st.session_state["reporting_country"] = "IN"
    st.session_state[widget_key] = "IN"


def seed_selector_state(widget_key: str, application_key: str, fallback: str) -> None:
    """Seed a view-specific widget from durable state before rendering it."""
    st.session_state[widget_key] = st.session_state.get(application_key, fallback)


def clear_evidence_image() -> None:
    st.session_state.pop("evidence_image_upload", None)


def sync_ocr_language_selection() -> None:
    selected = st.session_state.get("ocr_language_selector")
    for code, english_label in OCR_LANGUAGE_LABELS.items():
        hindi_label = translate_ui_text(english_label, "hi")
        if selected in {english_label, hindi_label}:
            st.session_state["ocr_language_mode"] = code
            return


def ui_text(english_source: str) -> str:
    """Translate presentation text only; English source strings remain the fallback."""
    if not HINDI_UI_ENABLED:
        return english_source
    selected = st.session_state.get("ui_language", "English")
    language_code = "hi" if selected == "हिन्दी" else "en"
    return translate_ui_text(english_source, language_code)


def threat_network_svg_data_uri(language_code: str = "en") -> str:
    """Localize the illustration's visible labels without changing the source SVG."""
    svg = THREAT_NETWORK_SVG_PATH.read_text(encoding="utf-8")
    visible_labels = (
        "NULLYSIS global scam intelligence network",
        "A world map connects four evidence markers for suspicious links, impersonated identities, phishing email, and phone scams.",
        "GLOBAL SCAM & PHISHING INTELLIGENCE",
        "SUSPICIOUS LINK",
        "IMPERSONATED IDENTITY",
        "PHISHING EMAIL",
        "PHONE / SMS SCAM",
    )
    for source in visible_labels:
        svg_text = escape(source, quote=False)
        localized_text = escape(translate_ui_text(source, language_code), quote=False)
        svg = svg.replace(svg_text, localized_text)
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode("utf-8")).decode("ascii")


def safe_risk_error_detail(error: Exception, submitted_text: str) -> str:
    """Keep exception detail useful while removing submitted-message tokens."""
    detail = str(error)
    if submitted_text:
        detail = detail.replace(submitted_text, "[submitted content redacted]")
        for token in set(re.findall(r"\w+", submitted_text, flags=re.UNICODE)):
            detail = re.sub(rf"(?<!\w){re.escape(token)}(?!\w)", "[redacted]", detail, flags=re.IGNORECASE)
    return detail


def preserve_navigation_after_language_change() -> None:
    # Preserve the current route while replacing its locale-dependent label.
    source_labels = (
        "⌂  Home", "⌕  Investigate", "↗  Scan a URL",
        "◎  Reporting directory", "◈  Global Intelligence", "▤  Learn & Protect",
    )
    current = st.session_state.get("main_tabs")
    if current is None:
        return
    target_language = "hi" if st.session_state.get("ui_language") == "हिन्दी" else "en"
    for source in source_labels:
        if current in {source, translate_ui_text(source, "hi")}:
            st.session_state["main_tabs"] = translate_ui_text(source, target_language)
            break
    region_sources = ("All regions", "South Asia", "North America", "Europe", "Asia Pacific")
    current_region = st.session_state.get("intelligence_region")
    for source in region_sources:
        if current_region in {source, translate_ui_text(source, "hi")}:
            st.session_state["intelligence_region"] = translate_ui_text(source, target_language)
            break


# =========================================================
# DESIGN SYSTEM
# =========================================================

st.markdown("""
<style>
.stApp {
    background: #F7F4EA;
    color: #283B30;
    font-family: 'DM Sans', 'Nirmala UI', 'Noto Sans Devanagari', sans-serif;
    font-weight: 450;
}

/* A restrained global type-weight baseline; preserve explicit editorial styles. */
div[data-testid="stWidgetLabel"],
div[data-testid="stTabs"] button[role="tab"] { font-weight: 550; }
.stButton > button { font-weight: 600; }
div[data-testid="stTextInput"] input,
div[data-testid="stTextArea"] textarea,
div[data-testid="stSelectbox"] [data-baseweb="select"] { font-weight: 450; }

div.st-key-evidence_upload_zone {
    background: #FFFEFA;
    border: 1px solid #D6C19A;
    border-radius: 16px;
    padding: 16px 18px;
}
.evidence-upload-prompt { text-align: center; color: #283B30; padding: 5px 0 8px; }
.evidence-upload-prompt strong { display: block; font-size: 16px; font-weight: 600; margin: 5px 0; }
.evidence-upload-prompt p { margin: 0; color: #687064; font-size: 13px; }
.evidence-upload-icon { color: #A18B58; font-size: 27px; line-height: 1; }
.evidence-upload-meta { color: #526B55; font-weight: 550; }

:root {
    --nullysis-ivory: #F7F4EA;
    --nullysis-champagne: #D6C19A;
    --nullysis-gold: #A18B58;
    --nullysis-olive: #92936B;
    --nullysis-stone: #DCD8CA;
    --nullysis-charcoal: #34352F;
    --nullysis-forest: #283B30;
}

.block-container {
    max-width: 1180px;
    padding-top: 1.5rem;
    padding-bottom: 4rem;
}

/* Streamlit scrolls its inner main element, so keep the branded header fixed
   to the viewport and reserve its initial height in the content flow. */
div[data-testid="stMainBlockContainer"] { padding-top: 5.45rem !important; }
main[data-testid="stMain"] {
    scroll-timeline-name: --nullysis-app-scroll;
    scroll-timeline-axis: block;
}

div.st-key-brand_header {
    position: fixed;
    top: 0;
    left: max(16px, calc((100vw - 1212px) / 2));
    right: max(16px, calc((100vw - 1212px) / 2));
    width: auto !important;
    box-sizing: border-box;
    /* Streamlit's transparent toolbar overlay sits at 999990 and otherwise
       intercepts pointer input over these fixed header controls. */
    z-index: 1000000;
    margin-top: 0;
    padding: 1.1rem 0 .85rem;
    --header-pad-top: 1.1rem;
    --header-pad-bottom: .85rem;
    --header-mark-size: 64px;
    background: rgba(247, 244, 234, .96);
    border-bottom: 1px solid #DED9CC;
    backdrop-filter: blur(14px);
    -webkit-backdrop-filter: blur(14px);
}

div.st-key-header_controls [data-testid="stHorizontalBlock"] { gap: .65rem; }

#MainMenu, footer {
    visibility: hidden;
}

header[data-testid="stHeader"] {
    background: transparent;
}

.brand {
    font-family: 'Playfair Display', serif;
    font-size: 32px;
    font-weight: 700;
    letter-spacing: 3px;
    color: #283B30;
}

div.st-key-brand_logo img {
    animation: logo-enter .65s cubic-bezier(.2,.75,.25,1) both;
    width: var(--header-mark-size);
    height: var(--header-mark-size);
    object-fit: contain;
    transition: transform .22s ease, filter .22s ease;
}

div.st-key-brand_logo img:hover {
    transform: translateY(-2px) scale(1.025);
    filter: drop-shadow(0 5px 8px #B3955530);
}

.gold {
    color: #B39555;
}

.tagline {
    font-size: 10px;
    letter-spacing: 3px;
    color: #898779;
}

.hero {
    padding: 42px 38px 38px;
    animation: reveal .65s ease-out both;
    border: 1px solid #E5E0D4;
    border-radius: 24px;
    background: linear-gradient(125deg, #FFFEFA 0%, #F5F2E9 68%, #EEE9DC 100%);
    box-shadow: 0 20px 55px #283B300A;
}

.hero-title {
    font-family: 'Playfair Display', serif;
    font-size: clamp(36px, 5vw, 64px);
    line-height: 1.15;
    color: #283B30;
}

.hero-gold {
    color: #AC9055;
    font-style: italic;
}

.hero-description {
    color: #77796F;
    font-size: 15px;
    line-height: 1.8;
    max-width: 680px;
}

.home-hero-title {
    font-family: 'Playfair Display', serif;
    font-size: clamp(38px, 4.2vw, 53px);
    font-weight: 700;
    line-height: 1.12;
    letter-spacing: -1px;
    color: #20382A;
    margin: 15px 0 17px;
}

.home-brand-wordmark {
    display: flex;
    align-items: baseline;
    width: max-content;
    max-width: 100%;
    color: var(--nullysis-forest);
    font-family: Georgia, 'Times New Roman', serif;
    font-size: clamp(72px, 10vw, 120px);
    font-weight: 700;
    letter-spacing: -.026em;
    line-height: .94;
    margin: 16px 0 27px;
    white-space: nowrap;
}
.home-brand-letter { display: inline-block; }
.home-brand-letter:nth-child(2) { margin-left: .014em; }
.home-brand-letter:nth-child(3) { margin-left: .006em; }
.home-brand-letter:nth-child(4) { margin-left: .012em; }
.home-brand-letter:nth-child(5) { margin-left: .006em; }
.home-brand-letter:nth-child(6) { margin-left: .012em; }
.home-brand-letter:nth-child(7) { margin-left: .014em; }
.home-brand-letter:nth-child(8) { margin-left: .012em; }
.home-brand-dot {
    display: inline-block;
    color: var(--nullysis-gold);
    font-size: .76em;
    line-height: 1;
    margin-left: .075em;
    transform: translateY(-.025em);
}
.home-brand-wordmark.is-animated { animation: wordmark-breathe 9s ease-in-out 1s 1; }
.home-brand-wordmark.is-animated .home-brand-letter {
    animation: wordmark-letter-arrive .62s cubic-bezier(.18,.72,.28,1) both;
    animation-delay: calc(var(--letter-index) * 55ms);
}
.home-brand-wordmark.is-animated .home-brand-dot {
    animation: wordmark-letter-arrive .62s cubic-bezier(.18,.72,.28,1) both,
               dot-reveal 1.1s ease-out 420ms both;
}

.home-hero-copy {
    color: #6D746A;
    font-size: 17px;
    font-weight: 550;
    line-height: 1.7;
    max-width: 640px;
    margin-bottom: 22px;
}

.threat-network-illustration {
    display: block;
    width: 100%;
    height: auto;
    filter: drop-shadow(0 18px 35px #283B3015);
    animation: network-arrive .75s cubic-bezier(.2,.75,.25,1) both;
}

.home-actions [data-testid="stButton"] button { min-height: 48px; }
.home-actions-secondary button { background: #FFFEFA; color: #344B3B; border-color: #CFC8B8; }

.capability-strip { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); border-top: 1px solid #DED9CC; border-bottom: 1px solid #DED9CC; margin-top: 24px; }
.capability-item { padding: 22px 24px 23px 0; transition: transform .22s ease, color .22s ease; }
.capability-item + .capability-item { border-left: 1px solid #DED9CC; padding-left: 24px; }
.capability-item:hover { transform: translateY(-3px); color: #314B39; }
.capability-symbol { color: #A1844E; font-size: 20px; line-height: 1; margin-bottom: 12px; }
.capability-title { color: #283B30; font-size: 17px; font-weight: 650; margin-bottom: 5px; }
.capability-copy { color: #77796F; font-size: 13px; line-height: 1.55; }

.security-advisory {
    background: #FFFDF7;
    border: 1px solid #E5D9BB;
    border-left: 4px solid #B39555;
    border-radius: 15px;
    padding: 24px 78px 24px 27px;
    box-shadow: 0 10px 30px #283B3008;
    animation: reveal .45s ease-out both;
}
.security-advisory-label { color: #8B6D32; font-size: 11px; font-weight: 800; letter-spacing: 1.55px; }
.security-advisory h3 { color: #263B2D; font-family: 'Playfair Display', serif; font-size: 24px; font-weight: 700; margin: 8px 0 7px; }
.security-advisory p { color: #59645A; font-size: 16px; font-weight: 550; line-height: 1.65; margin: 0; }
.security-advisory-foot { display: flex; align-items: center; flex-wrap: wrap; gap: 7px; border-top: 1px solid #EAE4D6; margin-top: 16px; padding-top: 12px; color: #59645A; font-size: 14px; font-weight: 600; }
.india-flag-mark { display: inline-block; width: 27px; height: 18px; flex: 0 0 auto; border: 1px solid #D5D0C4; border-radius: 2px; vertical-align: middle; }
.security-advisory-foot a { font-weight: 600; }
div.st-key-dismiss_home_advisory button {
    min-width: 40px;
    width: 40px;
    height: 40px;
    padding: 0;
    color: #526B55;
    background: transparent;
    border: 1px solid #E5D9BB;
    font-size: 20px;
    line-height: 1;
}
div.st-key-home_advisory { position: relative; }
div.st-key-home_advisory div.st-key-dismiss_home_advisory {
    position: absolute;
    top: 12px;
    right: 12px;
    z-index: 2;
}
div.st-key-dismiss_home_advisory button:hover {
    color: #263A2D;
    background: #F0EADB;
    border-color: #CFC19F;
}

div.st-key-launch_advisory_overlay {
    position: fixed !important;
    inset: 0 !important;
    z-index: 2000 !important;
    box-sizing: border-box;
    display: flex;
    align-items: center;
    justify-content: center;
    width: 100vw !important;
    height: 100vh !important;
    height: 100dvh !important;
    margin: 0 !important;
    padding: clamp(18px, 3.5vh, 32px) clamp(13px, 3vw, 28px) !important;
    overflow-y: auto;
    background: var(--nullysis-ivory) !important;
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
    animation: launch-overlay-arrive .35s ease-out both;
}
div.st-key-launch_advisory_overlay > div[data-testid="stVerticalBlock"] {
    width: min(900px, 100%);
    margin: auto;
}
div.st-key-launch_advisory_card {
    position: relative;
    box-sizing: border-box;
    width: 100%;
    padding: clamp(28px, 5vw, 58px);
    border: 1px solid var(--nullysis-stone);
    border-top: 3px solid var(--nullysis-champagne);
    border-radius: 24px;
    background: var(--nullysis-ivory);
    overflow: hidden;
    box-shadow: 0 24px 72px #34352F1A;
    animation: launch-card-arrive .55s cubic-bezier(.2,.75,.25,1) both;
}
div.st-key-launch_advisory_card > div[data-testid="stVerticalBlock"] { gap: 1rem; }
.launch-advisory-brandline {
    display: flex;
    align-items: center;
    gap: 13px;
    margin: 0 0 19px;
    position: relative;
    z-index: 1;
}
.launch-advisory-brandline img { display: block; width: 70px; height: 56px; object-fit: contain; }
.launch-advisory-brandline .gold-dot { color: var(--nullysis-gold); }
.launch-advisory-dialog-heading {
    position: relative;
    z-index: 1;
    margin: 0 0 16px;
    color: var(--nullysis-forest);
    font-family: 'Playfair Display', Georgia, serif;
    font-size: clamp(22px, 3vw, 28px);
    font-weight: 600;
    line-height: 1.3;
}
.launch-advisory-watermark {
    position: absolute;
    width: min(78vw, 720px);
    height: auto;
    right: -10%;
    bottom: -20%;
    opacity: .035;
    pointer-events: none;
    user-select: none;
}
.launch-advisory-kicker,
.launch-advisory-heading,
.launch-advisory-message,
.launch-advisory-action,
.launch-ai-assessment-notice,
.launch-advisory-reporting { position: relative; z-index: 1; }
.launch-advisory-kicker {
    color: var(--nullysis-gold);
    font-size: 12px;
    font-weight: 800;
    letter-spacing: .15em;
    line-height: 1.5;
    margin: 0 52px 13px 0;
    text-transform: uppercase;
}
.launch-advisory-heading {
    max-width: 700px;
    color: var(--nullysis-forest);
    font-family: 'Playfair Display', Georgia, serif;
    font-size: clamp(34px, 5vw, 52px);
    font-weight: 700;
    letter-spacing: -.025em;
    line-height: 1.12;
    margin: 0 0 17px;
}
.launch-advisory-message {
    max-width: 700px;
    color: var(--nullysis-charcoal);
    font-size: clamp(17px, 1.55vw, 20px);
    line-height: 1.7;
    margin: 0;
}
.launch-advisory-action {
    margin: 24px 0 0;
    padding: 18px 20px;
    border-left: 3px solid var(--nullysis-olive);
    border-radius: 0 12px 12px 0;
    background: #DCD8CA66;
}
.launch-advisory-action-label,
.launch-advisory-reporting-label {
    color: var(--nullysis-gold);
    font-size: 11px;
    font-weight: 800;
    letter-spacing: .11em;
    line-height: 1.5;
    margin-bottom: 6px;
    text-transform: uppercase;
}
.launch-advisory-action-copy {
    color: var(--nullysis-charcoal);
    font-size: 17px;
    font-weight: 650;
    line-height: 1.55;
    margin: 0;
}
.launch-ai-assessment-notice {
    margin-top: 8px;
    padding: 14px 16px;
    border: 1px solid var(--nullysis-champagne);
    border-radius: 12px;
    background: #F2EBDD;
}
.launch-ai-assessment-notice h2 {
    color: var(--nullysis-forest);
    font-size: 13px;
    font-weight: 750;
    letter-spacing: .055em;
    line-height: 1.45;
    margin: 0 0 6px;
}
.launch-ai-assessment-notice p {
    color: var(--nullysis-charcoal);
    font-size: 13px;
    line-height: 1.55;
    margin: 0;
}
.launch-advisory-reporting {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    margin-top: 24px;
    padding-top: 20px;
    border-top: 1px solid var(--nullysis-stone);
    color: var(--nullysis-charcoal);
    font-size: 15px;
    line-height: 1.6;
}
.launch-advisory-reporting a { font-weight: 700; }
.launch-advisory-india-flag {
    display: block;
    width: 36px;
    height: 24px;
    flex: 0 0 auto;
    border: 1px solid var(--nullysis-stone);
    border-radius: 3px;
}
div.st-key-launch_advisory_controls {
    width: min(900px, 100%);
    margin: 0 auto 15px;
}
div.st-key-launch_advisory_close_row {
    display: flex;
    justify-content: flex-end;
    margin-bottom: 4px;
}
div.st-key-launch_advisory_close_row button {
    min-height: 42px;
    padding: 0 14px;
    border: 1px solid var(--nullysis-stone);
    border-radius: 999px;
    background: var(--nullysis-ivory);
    color: var(--nullysis-forest);
    font-size: 14px;
    font-weight: 700;
    line-height: 1;
}
div.st-key-launch_advisory_close_row button:hover { background: #DCD8CA66; }
div.st-key-launch_advisory_actions [data-testid="stHorizontalBlock"] { align-items: center; }
div.st-key-continue_to_nullysis button {
    min-height: 58px;
    padding: 0 28px;
    font-size: 17px;
    font-weight: 750;
}
div.st-key-launch_advisory_search button {
    min-height: 48px;
    border-color: var(--nullysis-stone);
    background: transparent;
}

.risk-intelligence {
    border: 1px solid #E5E0D4;
    border-radius: 17px;
    background: linear-gradient(145deg, #FFFEFA, #F7F5EE);
    padding: 20px 22px;
    margin: 20px 0 12px;
}
.risk-intelligence-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
.risk-eyebrow { color: #A1844E; font-size: 10px; font-weight: 700; letter-spacing: 1.8px; }
.risk-level-label { color: #263B2D; font-family: 'Playfair Display', serif; font-size: 28px; margin-top: 3px; }
.risk-index { display: flex; align-items: flex-end; flex-direction: column; gap: 2px; color: #77796F; font-size: 11px; }
.risk-index strong { color: #263B2D; font-family: 'Playfair Display', serif; font-size: 25px; line-height: 1.1; }
.risk-meter { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 6px; margin: 13px 0 10px; }
.risk-band { height: 34px; background: #E9E6DE; border-radius: 7px; display: flex; align-items: flex-end; padding: 0 8px 5px; position: relative; overflow: hidden; }
.risk-band span { color: #77796F; font-size: 10px; position: relative; z-index: 1; }
.risk-band.is-active:nth-child(1) { background: #DCE7D9; }
.risk-band.is-active:nth-child(2) { background: #E6E7D3; }
.risk-band.is-active:nth-child(3) { background: #EBDDBB; }
.risk-band.is-active:nth-child(4) { background: #E8C9B4; }
.risk-band.is-active:nth-child(5) { background: #DDB8B4; }
.risk-footnote { color: #88877D; font-size: 11px; margin: 9px 0 0; line-height: 1.5; }
.result-category { color: #9A7B3D; font-size: 11px; font-weight: 700; letter-spacing: 1.3px; text-transform: uppercase; margin: 18px 0 5px; }
.result-explanation { color: #59645A; font-size: 15px; line-height: 1.6; margin: 0 0 18px; max-width: 850px; }
.reporting-assistance { border-top: 1px solid #E5E0D4; padding-top: 18px; margin-top: 22px; }
.reporting-assistance h4 { margin: 0 0 10px; }
.response-team { background: #F5F3EB; border-left: 3px solid #B39555; border-radius: 5px 10px 10px 5px; padding: 10px 13px; margin: 8px 0; }
.response-team a { font-size: 12px; }

.eyebrow {
    color: #A1844E;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 2.5px;
    text-transform: uppercase;
}

.section-heading {
    font-family: 'Playfair Display', serif;
    font-size: 30px;
    color: #283B30;
}

@keyframes reveal {
    from {
        opacity: 0;
        transform: translateY(18px);
    }
    to {
        opacity: 1;
        transform: translateY(0);
    }
}

@keyframes pulse {
    0%, 100% { opacity: 1; }
    50% { opacity: .35; }
}

@keyframes logo-enter {
    from { opacity: 0; transform: translateY(5px); }
    to { opacity: 1; transform: translateY(0); }
}

@keyframes brand-arrive {
    from { opacity: 0; transform: translateY(4px); }
    to { opacity: 1; transform: translateY(0); }
}

@keyframes compact-brand-mark {
    from { transform: scale(1); }
    to { transform: scale(.78); }
}

@keyframes compact-header-spacing {
    from { padding-top: var(--header-pad-top); padding-bottom: var(--header-pad-bottom); }
    to { padding-top: .34rem; padding-bottom: .32rem; }
}

@keyframes compact-header-mark {
    from { width: var(--header-mark-size); height: var(--header-mark-size); }
    to { width: 48px; height: 48px; }
}

@keyframes wordmark-letter-arrive {
    from { opacity: 0; transform: translateY(7px); }
    to { opacity: 1; transform: translateY(0); }
}

@keyframes wordmark-breathe {
    0%, 100% { opacity: 1; }
    50% { opacity: .965; }
}

@keyframes dot-reveal {
    from { color: var(--nullysis-champagne); }
    to { color: var(--nullysis-gold); }
}

@keyframes launch-overlay-arrive {
    from { opacity: 0; }
    to { opacity: 1; }
}

@keyframes launch-card-arrive {
    from { opacity: 0; transform: translateY(8px); }
    to { opacity: 1; transform: translateY(0); }
}

@keyframes network-arrive {
    from { opacity: 0; transform: translateY(8px); }
    to { opacity: 1; transform: translateY(0); }
}

div[data-testid="stTabs"] [role="tablist"] { border-bottom: 1px solid #E5E0D4; gap: 8px; padding: 5px 0 11px; }
div[data-testid="stTabs"] [role="tab"] {
    border: 1px solid transparent;
    border-radius: 10px;
    padding: 11px 15px;
    color: #344B3B;
    font-weight: 700;
    white-space: nowrap;
    transition: color .18s ease, background-color .18s ease, border-color .18s ease, transform .18s ease;
}
div[data-testid="stTabs"] [role="tab"]:hover { background: #EEECE3; border-color: #DED9CC; transform: translateY(-1px); }
div[data-testid="stTabs"] [role="tab"][aria-selected="true"] { color: #FFFEFA !important; background: #344B3B !important; border-color: #344B3B !important; }

div[data-testid="stSegmentedControl"] {
    border: 1px solid #DAD5C9;
    border-radius: 11px;
    background: rgba(255, 254, 250, .78);
    padding: 3px;
}

@supports (animation-timeline: scroll()) {
    div.st-key-brand_header {
        animation: compact-header-spacing linear both;
        animation-timeline: --nullysis-app-scroll;
        animation-range: 0px 180px;
    }
    div.st-key-brand_logo img {
        animation: logo-enter .65s cubic-bezier(.2,.75,.25,1) both,
                   compact-header-mark linear both;
        animation-timeline: auto, --nullysis-app-scroll;
        animation-range: normal, 0px 180px;
        transform-origin: left center;
    }
}

@media (prefers-reduced-motion: reduce) {
    div.st-key-brand_logo img,
    div.st-key-brand_header,
    .hero,
    .security-advisory,
    .threat-network-illustration,
    .home-brand-wordmark,
    .home-brand-letter,
    .home-brand-dot,
    div.st-key-launch_advisory_overlay,
    div.st-key-launch_advisory_card {
        animation: none !important;
        transition: none !important;
    }
    .info-card, .stButton > button, .capability-item, div[data-testid="stTabs"] [role="tab"] { transition: none; }
}

@media (max-width: 800px) {
    .block-container { padding-left: 1rem; padding-right: 1rem; padding-top: .8rem; }
    .hero { padding: 26px 20px 24px; border-radius: 18px; }
    .home-hero-title { font-size: clamp(34px, 9vw, 48px); }
    .home-brand-wordmark { font-size: clamp(46px, 13vw, 72px); letter-spacing: -.026em; margin-top: 5px; }
    .home-hero-copy { font-size: 14px; }
    div.st-key-home_hero [data-testid="stHorizontalBlock"] {
        display: flex !important;
        flex-direction: column !important;
        flex-wrap: nowrap !important;
    }
    div.st-key-home_hero [data-testid="column"] { flex: 1 1 100% !important; width: 100% !important; min-width: 100% !important; }
    .threat-network-illustration { margin-top: 10px; }
    .capability-strip { grid-template-columns: 1fr; }
    .capability-item, .capability-item + .capability-item { border-left: 0; padding: 16px 0; }
    .capability-item + .capability-item { border-top: 1px solid #E5E0D4; }
    .security-advisory { padding: 18px 64px 18px 18px; }
    .security-advisory h3 { font-size: 21px; }
    .security-advisory p { font-size: 15px; }
    .risk-intelligence { padding: 16px; }
    .risk-band { height: 30px; padding-left: 5px; padding-right: 3px; }
    .risk-band span { font-size: 9px; }
    .risk-index strong { font-size: 22px; }
}

@media (max-width: 800px) {
    div.st-key-brand_header {
        --header-pad-top: .8rem;
        --header-pad-bottom: .65rem;
        --header-mark-size: 54px;
        padding-top: var(--header-pad-top);
        padding-bottom: var(--header-pad-bottom);
    }
    div.st-key-brand_logo img { width: var(--header-mark-size) !important; height: var(--header-mark-size) !important; }
    div[data-testid="stTabs"] [role="tablist"] { gap: 4px; }
    div[data-testid="stTabs"] [role="tab"] { padding: 9px 11px; font-size: 13px; }
}

@media (prefers-reduced-motion: reduce) {
    div.st-key-brand_logo img { animation: none !important; }
}

@media (max-width: 520px) {
    div[data-testid="stMainBlockContainer"] { padding-top: 7.1rem !important; }
    div.st-key-brand_header > [data-testid="stLayoutWrapper"] > [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] > [data-testid="stVerticalBlock"] > [data-testid="stLayoutWrapper"] > [data-testid="stHorizontalBlock"] {
        flex-wrap: nowrap !important;
        align-items: center !important;
    }
    div.st-key-brand_header > [data-testid="stLayoutWrapper"] > [data-testid="stHorizontalBlock"] > [data-testid="stColumn"]:first-child {
        flex: 0 0 58px !important;
        width: 58px !important;
        min-width: 58px !important;
    }
    div.st-key-brand_header > [data-testid="stLayoutWrapper"] > [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] > [data-testid="stVerticalBlock"] > [data-testid="stLayoutWrapper"] > [data-testid="stHorizontalBlock"] > [data-testid="stColumn"]:last-child {
        flex: 1 1 auto !important;
        width: auto !important;
        min-width: 0 !important;
    }
    div.st-key-header_controls [data-testid="stHorizontalBlock"] { flex-wrap: wrap !important; justify-content: flex-start !important; }
    div.st-key-header_controls [data-testid="stSelectbox"] { flex: 1 1 100%; width: 100%; min-width: 0; }
    div.st-key-header_controls [data-testid="stSelectbox"] [data-baseweb="select"] { min-width: 0; }
    .security-advisory-label { font-size: 10px; letter-spacing: 1px; }
    .security-advisory-foot { font-size: 13px; }
    div.st-key-launch_advisory_overlay { padding: 14px 12px 18px !important; }
    div.st-key-launch_advisory_overlay > div[data-testid="stVerticalBlock"] { width: 100%; }
    div.st-key-launch_advisory_card { padding: 28px 21px 22px; border-radius: 19px; }
    .launch-advisory-watermark { width: 125vw; right: -25%; bottom: -8%; }
    .launch-advisory-kicker { font-size: 10px; letter-spacing: .11em; }
    .launch-advisory-heading { font-size: clamp(31px, 9vw, 40px); margin-bottom: 13px; }
    .launch-advisory-message { font-size: 17px; line-height: 1.62; }
    .launch-advisory-action { margin-top: 18px; padding: 15px; }
    .launch-advisory-action-copy { font-size: 16px; }
    .launch-advisory-reporting { margin-top: 18px; padding-top: 15px; font-size: 14px; }
    div.st-key-launch_advisory_controls { margin-bottom: 10px; }
    div.st-key-launch_advisory_close_row button { min-height: 40px; }
    div.st-key-launch_advisory_actions [data-testid="stHorizontalBlock"] { flex-wrap: wrap; }
    div.st-key-launch_advisory_actions [data-testid="column"] { flex: 1 1 100% !important; width: 100% !important; min-width: 100% !important; }
    div.st-key-continue_to_nullysis button { width: 100%; }
}

.live-dot {
    display: inline-block;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #77966A;
    margin-right: 8px;
    animation: pulse 1.8s infinite;
}

.info-card {
    background: #FFFEFA;
    border: 1px solid #E7E0D2;
    border-radius: 13px;
    padding: 21px;
    transition: transform .25s ease, box-shadow .25s ease;
    margin-bottom: 12px;
}

.info-card:hover {
    transform: translateY(-4px);
    box-shadow: 0 12px 26px #283B3012;
}

.stButton > button {
    background: #344B3B;
    color: white;
    border: 1px solid #344B3B;
    border-radius: 9px;
    min-height: 45px;
    font-weight: 600;
}

.stButton > button:hover {
    background: #263A2D;
    border-color: #263A2D;
    color: white;
}

div[data-testid="stTextArea"] textarea {
    background: #FFFEFA;
    border: 1px solid #DEDACD;
    border-radius: 12px;
    color: #283B30;
    font-family: 'DM Sans', sans-serif;
    font-size: 14px;
    padding: 15px;
}

div[data-testid="stSelectbox"] > div > div {
    background: #FFFEFA;
    border-color: #DEDACD;
    border-radius: 9px;
}

div[data-testid="stSelectbox"] [data-baseweb="select"] > div,
div[data-testid="stMultiSelect"] [data-baseweb="select"] > div {
    background: rgba(255, 254, 250, .82);
    border-color: #D6D0C2;
    border-radius: 12px;
    box-shadow: 0 4px 14px #283B3008;
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
}

div[data-testid="stMetric"] {
    background: #FFFEFA;
    border: 1px solid #E7E0D2;
    padding: 16px;
    border-radius: 11px;
}

div[data-testid="stExpander"] {
    background: #FFFEFA;
    border: 1px solid #E7E0D2;
    border-radius: 10px;
}

div[data-testid="stVerticalBlockBorderWrapper"] {
    background: #FFFEFA;
    border-color: #E7E0D2;
    border-radius: 13px;
}

.footer {
    border-top: 1px solid #E5E1D5;
    margin-top: 65px;
    padding-top: 24px;
    text-align: center;
    color: #898779;
    font-size: 10px;
    letter-spacing: 2px;
}

a {
    color: #526B55 !important;
}

</style>
""", unsafe_allow_html=True)


# =========================================================
# MODEL
# =========================================================

@st.cache_resource
def load_unified_engine():
    return joblib.load(UNIFIED_MODEL_PATH)


class _UnavailableCache:
    """Network lookups may proceed without persistence if local storage fails."""
    @staticmethod
    def get(_key):
        return None

    @staticmethod
    def set(_key, _value, ttl_hours=24):
        return None


@st.cache_resource(show_spinner=False)
def load_intelligence_cache():
    try:
        return Cache(PROJECT_ROOT / "data" / "intelligence_v2_cache.sqlite3")
    except Exception:
        return _UnavailableCache()


@st.cache_resource(show_spinner=False, max_entries=1)
def load_muril_shadow_candidate(candidate_path, device="cpu"):
    """Optional, lazy CPU-first loader for the research-only MuRIL candidate."""
    from research.super_brain_v2.brain.inference import load_candidate
    return load_candidate(Path(candidate_path), device=device)


def run_optional_muril_shadow(text):
    enabled = os.environ.get("NULLYSIS_ENABLE_MURIL_SHADOW", "").strip() == "1"
    candidate_path = Path(os.environ.get(
        "NULLYSIS_MURIL_CANDIDATE_PATH",
        str(PROJECT_ROOT / "research" / "super_brain_v2" / "artifacts" / "muril_multitask_mtl"),
    ))
    device = os.environ.get("NULLYSIS_MURIL_DEVICE", "cpu").strip().lower()
    if device not in {"cpu", "cuda"}:
        device = "cpu"
    from src.intelligence_v2.research_shadow import run_shadow_inference
    return run_shadow_inference(
        text, enabled=enabled, candidate_dir=candidate_path,
        load_candidate=lambda: load_muril_shadow_candidate(str(candidate_path), device),
    )


def load_runtime_secrets():
    """Read optional credentials from process env or Streamlit Cloud secrets."""
    if os.environ.get("URLHAUS_AUTH_KEY"):
        return
    try:
        key = st.secrets.get("URLHAUS_AUTH_KEY")
    except Exception:
        key = None
    if key:
        os.environ["URLHAUS_AUTH_KEY"] = str(key)


def feature_enabled(name, default=False):
    value = os.environ.get(name)
    if value is None:
        try:
            value = st.secrets.get(name)
        except Exception:
            value = None
    if value is None:
        return bool(default)
    return str(value).strip().casefold() in {"1", "true", "yes", "on"}


def investigation_signature(text, source, actions):
    payload = json.dumps({"text": text or "", "source": source or "pasted_text",
                          "actions": sorted(actions or [])}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _human_review_db_path():
    explicit_db = os.environ.get("NULLYSIS_HUMAN_REVIEW_DB_PATH")
    if explicit_db:
        return Path(explicit_db)
    explicit_queue = os.environ.get("NULLYSIS_FEEDBACK_QUEUE_PATH")
    if explicit_queue:
        return Path(explicit_queue).with_suffix(".sqlite3")
    return PROJECT_ROOT / "data" / "feedback" / "human_review.sqlite3"


def _submit_review_sample(text, *, uncertain, session_key, input_source="pasted_text", model_verdict=None):
    """Write only an explicitly consented, redacted sample to durable local SQLite storage."""
    from src.intelligence_v2.human_review import HumanReviewStore

    store = HumanReviewStore(_human_review_db_path())
    result = store.submit_sample(
        text,
        consent=True,
        session_key=session_key,
        input_source=input_source,
        model_verdict_at_submission=model_verdict,
        uncertain=uncertain,
    )
    # Keep JSONL queue compatibility when NULLYSIS_FEEDBACK_QUEUE_PATH is configured.
    if os.environ.get("NULLYSIS_FEEDBACK_QUEUE_PATH"):
        from research.super_brain_v2.brain.feedback import ReviewQueue
        queue = ReviewQueue(Path(os.environ["NULLYSIS_FEEDBACK_QUEUE_PATH"]))
        try:
            queue.submit(text, consent=True, session_key=session_key, uncertain=uncertain)
        except Exception:
            pass
    return result


def _withdraw_review_sample(sample_hash, session_key):
    from src.intelligence_v2.human_review import HumanReviewStore

    store = HumanReviewStore(_human_review_db_path())
    removed_db = store.withdraw_sample(sample_hash, session_key=session_key)
    removed_jsonl = False
    if os.environ.get("NULLYSIS_FEEDBACK_QUEUE_PATH"):
        from research.super_brain_v2.brain.feedback import ReviewQueue
        queue = ReviewQueue(Path(os.environ["NULLYSIS_FEEDBACK_QUEUE_PATH"]))
        removed_jsonl = queue.delete_sample(sample_hash, session_key=session_key)
    return bool(removed_db or removed_jsonl)


@st.cache_data(ttl=3600, show_spinner=False)
def load_safety_guides():
    import json
    return json.loads(SAFETY_GUIDES_PATH.read_text(encoding="utf-8"))["guides"]


@st.cache_data(ttl=3600, show_spinner=False)
def load_home_advisories():
    payload = json.loads(HOME_ADVISORIES_PATH.read_text(encoding="utf-8"))
    advisories = payload.get("advisories") if isinstance(payload, dict) else None
    if not isinstance(advisories, list) or not advisories:
        raise ValueError("Home advisory data must contain a non-empty advisories list")

    seen_ids = set()
    required_fields = ("id", "category", "heading", "message", "action")
    for index, advisory in enumerate(advisories):
        if not isinstance(advisory, dict):
            raise ValueError(f"Home advisory entry {index} must be an object")
        if any(not isinstance(advisory.get(field), str) or not advisory[field].strip()
               for field in required_fields):
            raise ValueError(f"Home advisory entry {index} has missing or invalid fields")
        if advisory["id"] in seen_ids:
            raise ValueError(f"Home advisory entry {index} has a duplicate id")
        seen_ids.add(advisory["id"])
    return advisories


@st.cache_resource(show_spinner=False)
def home_advisory_rotation_state():
    """Remember the last public advisory so adjacent sessions do not repeat it."""
    return {"previous_id": None}


def choose_launch_advisory(advisories):
    rotation = home_advisory_rotation_state()
    rows = list(advisories or [])
    previous_id = rotation.get("previous_id")
    chooser = None
    ids = [row.get("id") for row in rows if isinstance(row, dict)]
    if previous_id in ids and len(rows) > 1:
        next_id = ids[(ids.index(previous_id) + 1) % len(ids)]
        chooser = lambda options: next(
            (item for item in options if item.get("id") == next_id), options[0]
        )
    advisory = choose_home_advisory(rows, chooser=chooser, previous_id=previous_id)
    if advisory:
        rotation["previous_id"] = advisory.get("id")
    return advisory


def initialize_home_advisory():
    """Select an optional homepage advisory without blocking the application."""
    try:
        advisory_rows = load_home_advisories()
        return choose_launch_advisory(advisory_rows)
    except Exception:
        LOGGER.exception(
            "Home advisory initialization failed; continuing without the optional advisory"
        )
        return None


def launch_advisory_reporting_markup(country_code):
    """Render only contacts already verified in the reporting directory."""
    code = str(country_code or "IN").upper()
    row = country_record(code)
    country = COUNTRY_NAMES.get(code, code)

    if code == "IN" and row:
        helpline = row.get("cybercrime_fraud_helpline", {}).get("value") or "1930"
        portal = row.get("complaint_website", {}).get("value") or "https://cybercrime.gov.in/"
        flag = INDIA_FLAG_MARKUP.replace("india-flag-mark", "launch-advisory-india-flag")
        return (
            '<div class="launch-advisory-reporting">'
            f'{flag}<div><div class="launch-advisory-reporting-label">'
            f'{escape(ui_text("India’s official Cyber Crime Helpline"))}</div>'
            f'<strong>{escape(helpline)}</strong> · '
            f'<a href="{escape(portal, quote=True)}" target="_blank" rel="noopener noreferrer">'
            f'{escape(ui_text("Official reporting portal"))}</a></div></div>'
        )

    if row and row.get("coverage_status") == "verified_national_route":
        agency = row.get("national_cybercrime_agency", {}).get("value")
        portal = row.get("complaint_website", {}).get("value")
        helpline = row.get("cybercrime_fraud_helpline", {}).get("value")
        source = row.get("national_cybercrime_agency", {}).get("source_url") or portal
        details = []
        if agency:
            details.append(f'<strong>{escape(agency)}</strong>')
        if helpline:
            details.append(f'{escape(ui_text("Official cybercrime/fraud helpline"))}: <strong>{escape(helpline)}</strong>')
        if portal:
            details.append(
                f'<a href="{escape(portal, quote=True)}" target="_blank" rel="noopener noreferrer">'
                f'{escape(ui_text("Open official reporting portal"))}</a>'
            )
        if source:
            details.append(
                f'<a href="{escape(source, quote=True)}" target="_blank" rel="noopener noreferrer">'
                f'{escape(ui_text("Verified source"))}</a>'
            )
        return (
            '<div class="launch-advisory-reporting"><div>'
            f'<div class="launch-advisory-reporting-label">'
            f'{escape(ui_text("Verified reporting route · {country}").format(country=country))}</div>'
            f'<div>{" · ".join(details)}</div></div></div>'
        )

    search_url = official_reporting_search_url(country)
    return (
        '<div class="launch-advisory-reporting"><div>'
        f'<div class="launch-advisory-reporting-label">'
        f'{escape(ui_text("Reporting information · {country}").format(country=country))}</div>'
        f'<div>{escape(ui_text("No verified national reporting route is listed for this country yet. You can check the Reporting Directory after continuing."))}</div>'
        f'<a href="{escape(search_url, quote=True)}" target="_blank" rel="noopener noreferrer">'
        f'{escape(ui_text("Search for official reporting options"))}</a></div></div>'
    )


def navigate_to_tab(tab_label):
    st.session_state["main_tabs"] = tab_label


def dismiss_home_advisory():
    st.session_state["home_advisory_panel_dismissed"] = True


def dismiss_launch_advisory():
    st.session_state["launch_advisory_dismissed"] = True
    if st.session_state.get("home_advisory") is None:
        # Startup recovery may have left None in session state. Retry once when
        # the user continues so a transient data/selection issue cannot hide
        # the homepage advisory for the rest of the session.
        st.session_state["home_advisory"] = initialize_home_advisory()
    # The launch advisory is a dialog fragment. Force an app rerun so its
    # conditional caller is skipped and Streamlit closes the modal.
    st.rerun()


@st.dialog("NULLYSIS", width="large", position="center", dismissible=False)
def render_launch_advisory():
    with st.container(key="launch_advisory_overlay"):
        render_launch_advisory_content()


def render_launch_advisory_content():
    with st.container(key="launch_advisory_card"):
        with st.container(key="launch_advisory_controls", horizontal=True,
                          horizontal_alignment="right", vertical_alignment="center",
                          gap="small", wrap=True):
            if HINDI_UI_ENABLED:
                language_widget_key = "advisory_language_selector"
                seed_selector_state(language_widget_key, "ui_language", "English")
                st.segmented_control(
                    ui_text("Language"), options=("English", "हिन्दी"),
                    key=language_widget_key, on_change=sync_advisory_language_selection,
                    args=(language_widget_key,), label_visibility="collapsed",
                    help=ui_text("Language"), width="content",
                )
            country_widget_key = "advisory_country_selector"
            st.button(
                ui_text("🇮🇳 India"), key="advisory_pinned_india",
                help=ui_text("Quickly switch reporting guidance to India."),
                width="content", on_click=select_india, args=(country_widget_key,),
            )
            seed_selector_state(country_widget_key, "reporting_country", "IN")
            st.selectbox(
                ui_text("Reporting country"), options=COUNTRY_CODES,
                format_func=lambda code: f"{COUNTRY_NAMES[code]} ({code})",
                key=country_widget_key, on_change=sync_country_selection,
                args=(country_widget_key,),
                help=ui_text("Search all ISO-listed countries. India is always available with the pinned button."),
                label_visibility="collapsed", width="stretch",
            )
        with st.container(key="launch_advisory_close_row", horizontal=True,
                          horizontal_alignment="right", vertical_alignment="center"):
            st.button(
                ui_text("Close"),
                key="dismiss_launch_advisory",
                help=ui_text("Close this advisory and continue to NULLYSIS."),
                icon=":material/close:",
                on_click=dismiss_launch_advisory,
                width="content",
            )

        st.markdown(
            f'<img class="launch-advisory-watermark" src="{LOGO_SVG_DATA_URI}" '
            f'alt="" aria-hidden="true">'
            f'<div class="launch-advisory-brandline"><img src="{LOGO_SVG_DATA_URI}" '
            f'alt="{escape(ui_text("NULLYSIS N mark"), quote=True)}"></div>'
            f'<div class="launch-advisory-dialog-heading">'
            f'{escape(ui_text("A security note before you continue"))}</div>'
            f'<div class="launch-ai-assessment-notice"><h2>{escape(ui_text("UNDER DEVELOPMENT — AI ASSESSMENT NOTICE"))}</h2>'
            f'<p>{escape(ui_text("NULLYSIS is an evolving AI-assisted security tool. Its assessments are probabilistic and may be incomplete or inaccurate. A result should not be treated as a definitive determination that any message, link, or activity is safe or fraudulent. Always verify suspicious activity through official sources."))}</p></div>'
            f'{launch_advisory_reporting_markup(st.session_state.get("reporting_country", "IN"))}',
            unsafe_allow_html=True,
        )
        with st.container(key="launch_advisory_actions"):
            st.button(
                ui_text("Continue to NULLYSIS"),
                key="continue_to_nullysis",
                type="primary",
                icon=":material/arrow_forward:",
                width="stretch",
                on_click=dismiss_launch_advisory,
            )


def render_home_advisory(advisory):
    """Show the selected rotating advisory in its original homepage position."""
    if not isinstance(advisory, dict):
        return
    with st.container(key="home_advisory"):
        advisory_col, close_col = st.columns([9, 0.6], vertical_alignment="top")
        with advisory_col:
            st.markdown(
                f'<div class="security-advisory"><div class="security-advisory-label">'
                f'{escape(ui_text("SECURITY ADVISORY"))} · {escape(ui_text(advisory["category"]))}</div>'
                f'<h3>{escape(ui_text(advisory["heading"]))}</h3>'
                f'<p>{escape(ui_text(advisory["message"]))}</p>'
                f'<div class="security-advisory-foot"><strong>{escape(ui_text("One useful step"))}</strong> · '
                f'{escape(ui_text(advisory["action"]))}</div></div>',
                unsafe_allow_html=True,
            )
            st.markdown(
                launch_advisory_reporting_markup(st.session_state.get("reporting_country", "IN")),
                unsafe_allow_html=True,
            )
        with close_col:
            st.button(
                "×", key="dismiss_home_advisory",
                help=ui_text("Dismiss this advisory for this session."),
                on_click=dismiss_home_advisory,
            )

# =========================================================
# ADVISORY SOURCES
# =========================================================

RSS_SOURCES = [
    {
        "name": "CISA — United States",
        "region": "North America",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml"
    },
    {
        "name": "UK NCSC",
        "region": "Europe",
        "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"
    },
    {
        "name": "JPCERT/CC — Japan",
        "region": "Asia Pacific",
        "country": "Japan",
        "url": "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf"
    },
    {
        "name": "CERT-EU",
        "region": "Europe",
        "country": "EU institutions",
        "url": "https://cert.europa.eu/publications/security-advisories-rss"
    },
    {
        "name": "Centre for Cybersecurity Belgium",
        "region": "Europe",
        "country": "Belgium",
        "url": "https://ccb.belgium.be/advisories.xml"
    },
    {
        "name": "CERT Polska",
        "region": "Europe",
        "country": "Poland",
        "url": "https://cert.pl/en/rss.xml"
    }
]
RSS_SOURCES[0]["country"] = "United States"
RSS_SOURCES[1]["country"] = "United Kingdom"


def get_child_text(element, names):
    """Get the first available child field from an RSS or Atom entry."""

    for child in element.iter():
        key = child.tag.split("}")[-1].lower()

        if key in names:
            if child.text and child.text.strip():
                return child.text.strip()

            if child.attrib.get("href"):
                return child.attrib["href"]

    return ""


def parse_date(value):
    """Parse common RSS and Atom date formats without inventing dates."""

    if not value:
        return None

    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        pass

    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


@st.cache_data(ttl=900, show_spinner=False)
def _fetch_one_rss_source(source):
    response = requests.get(source["url"], timeout=(3, 8),
                            headers={"User-Agent": "NULLYSIS/2.0 public advisory reader"})
    response.raise_for_status()
    root = ET.fromstring(response.content)
    articles = []
    for entry in root.iter():
        if entry.tag.split("}")[-1].lower() not in {"item", "entry"}:
            continue
        title = get_child_text(entry, {"title"})
        link = ""
        for child in entry.iter():
            if child.tag.split("}")[-1].lower() != "link":
                continue
            href = child.attrib.get("href")
            rel = child.attrib.get("rel", "alternate")
            if href and rel in {"alternate", ""}:
                link = href
                break
            if child.text and child.text.strip():
                link = child.text.strip()
                break
        if not title or not link.startswith(("https://", "http://")):
            continue
        raw_description = get_child_text(entry, {"description", "summary", "encoded"})
        description = BeautifulSoup(raw_description, "html.parser").get_text(" ", strip=True)
        parsed = parse_date(get_child_text(entry, {"pubdate", "published", "updated", "date"}))
        articles.append({
            "title": title[:300], "description": description[:450], "link": link,
            "date": parsed.strftime("%d %b %Y, %H:%M UTC") if parsed else "Date not provided by source",
            "published_at": parsed.isoformat() if parsed else None,
            "timestamp": parsed.timestamp() if parsed else 0,
            "source": source["name"], "publisher": source["name"],
            "country": source.get("country", "Not supplied"), "region": source["region"],
        })
    return source["name"], articles


@st.cache_data(ttl=900, show_spinner=False)
def fetch_rss_advisories():
    articles, source_errors = [], []
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(_fetch_one_rss_source, source): source for source in RSS_SOURCES}
        for future in as_completed(futures):
            try:
                _, found = future.result()
                articles.extend(found)
            except Exception as error:
                source_errors.append(f"{futures[future]['name']} ({type(error).__name__})")
    articles.sort(key=lambda item: item["timestamp"], reverse=True)
    return articles, source_errors, datetime.now(timezone.utc).isoformat()


# =========================================================
# CERT-IN — INDIA
# =========================================================

@st.cache_data(ttl=900, show_spinner=False)
def fetch_certin(year=None):

    articles = []

    year = year or datetime.now(timezone.utc).year
    url = f"https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST02&year={year}"

    try:
        response = requests.get(
            url,
            timeout=15,
            headers={"User-Agent": "Mozilla/5.0"}
        )
        response.raise_for_status()

        soup = BeautifulSoup(response.text, "html.parser")

        for anchor in soup.find_all("a", href=True):

            text = anchor.get_text(" ", strip=True)

            if f"CIAD-{year}-" not in text:
                continue

            link = urljoin(url, anchor["href"])

            parent_text = anchor.parent.get_text(" ", strip=True)
            date_match = re.search(r"\b([A-Z][a-z]+\s+\d{1,2},\s+\d{4})\b", parent_text)
            parsed = parse_date(date_match.group(1)) if date_match else None
            title = re.sub(r"\s+", " ", parent_text).strip()

            articles.append({
                "title": title[:300] or text,
                "description": "Official CERT-In advisory. Open the source for its full scope, affected products and remediation steps.",
                "link": link,
                "date": parsed.strftime("%d %b %Y, %H:%M UTC") if parsed else "Date not provided by source",
                "published_at": parsed.isoformat() if parsed else None,
                "timestamp": parsed.timestamp() if parsed else 0,
                "source": "CERT-In — India",
                "publisher": "CERT-In",
                "country": "India",
                "region": "South Asia"
            })

    except Exception:
        pass

    return articles


@st.cache_data(ttl=1800, show_spinner=False)
def fetch_recent_scam_coverage():
    """Search only generic scam patterns; never send any user's message or indicators."""
    return lookup_public_context(
        ["share_otp_pin", "credential_harvest", "advance_fee", "install_app"],
        cache=Cache(), timeout=6,
    )


# =========================================================
# INDICATOR EXTRACTION
# =========================================================

def extract_indicators(text):

    urls = re.findall(
        r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
        text,
        re.IGNORECASE
    )

    emails = re.findall(
        r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
        text
    )

    phones = re.findall(
        r'(?<!\w)(?:\+91[\s-]?)?[6-9]\d{9}(?!\w)',
        text
    )

    upi_ids = re.findall(
        r'\b[a-zA-Z0-9._-]+@[a-zA-Z]{2,}\b',
        text
    )

    return {
        "URLs": list(dict.fromkeys(urls)),
        "Phone numbers": list(dict.fromkeys(phones)),
        "Email addresses": list(dict.fromkeys(emails)),
        "UPI-like IDs": list(dict.fromkeys(upi_ids))
    }


# =========================================================
# BEHAVIOURAL INTELLIGENCE — V1
# =========================================================

def analyse_message_behaviour(message, indicators=None):
    """
    Explain observable behaviour in a message.
    This is a transparent heuristic layer, not proof of fraud or a probability.
    """
    text = re.sub(r"\s+", " ", message or "").strip()
    lower = text.lower()
    indicators = indicators or extract_indicators(text)

    findings = []
    safe_context = None

    def add(level, title, evidence, explanation):
        findings.append({
            "level": level,
            "title": title,
            "evidence": evidence,
            "explanation": explanation
        })

    # A direct request to disclose authentication secrets is a strong signal.
    otp_request = re.search(
        r"\b(share|send|tell|provide|forward|reply with)\b.{0,45}\b(otp|one[- ]time password|verification code|security code)\b"
        r"|\b(otp|one[- ]time password|verification code|security code)\b.{0,45}\b(share|send|tell|provide|forward)\b",
        lower
    )
    pin_request = re.search(
        r"\b(share|send|tell|provide|enter|reveal)\b.{0,35}\b(up[iy]\s*pin|atm pin|card pin|password)\b",
        lower
    )
    # A warning such as "do not share your OTP" is not a request to disclose it.
    if otp_request and re.search(r"\b(?:do not|don't|never)\s+(?:ever\s+)?share\b", lower):
        explicit_disclosure_request = re.search(
            r"\b(send|tell|provide|forward|reply with)\b.{0,45}\b(otp|one[- ]time password|verification code|security code)\b",
            lower
        )
        if not explicit_disclosure_request:
            otp_request = None

    if otp_request or pin_request:
        match = otp_request or pin_request
        add(
            "critical",
            "Request for confidential authentication information",
            match.group(0),
            "Legitimate services should not ask you to disclose an OTP, PIN or password to a person in a message."
        )

    # Upfront payment, recharge or release-fee patterns.
    upfront = re.search(
        r"\b(registration fees?|joining fees?|processing fees?|security deposits?|"
        r"pay (?:a |the )?(?:fee|deposit|charge)|deposit (?:money|₹|rs\.?)|"
        r"recharge (?:your|the) account|top[- ]?up (?:your|the) account|"
        r"pay to (?:unlock|release|withdraw|activate)|withdrawal fee|"
        r"unlock (?:your )?(?:earnings|account|tasks?))\b",
        lower
    )
    if upfront:
        add(
            "critical",
            "Upfront payment or money-release condition",
            upfront.group(0),
            "Requests to pay, deposit, recharge or pay a fee to access work or release supposed earnings are a high-risk pattern."
        )

    # Unrealistic / low-effort earning promises, including the reported 5-games/₹20k example.
    activity = re.search(
        r"\b(play|playing|games?|watch|watching|like|liking|rate|rating|"
        r"review|reviews|click|clicking|follow|following|subscribe|"
        r"complete|completing|tasks?|surveys?)\b",
        lower
    )
    earning = re.search(
        r"\b(earn|earning|make|income|paid|payment|receive|get|win|"
        r"profit|salary)\b",
        lower
    )
    amount = re.search(
        r"(?:₹|rs\.?|inr)\s*\d[\d,]*(?:\.\d+)?\s*(?:k|lakh|lakhs)?"
        r"|\b\d{1,3}(?:,\d{3})+(?:\.\d+)?\b"
        r"|\b\d+(?:\.\d+)?\s*k\b",
        lower
    )
    frequency = re.search(
        r"\b(per day|a day|daily|every day|each day|per hour|hourly|"
        r"per week|weekly|in one day)\b",
        lower
    )
    if activity and earning and amount and frequency:
        evidence = text[max(0, min(activity.start(), earning.start()) - 25):
                       min(len(text), max(amount.end(), frequency.end()) + 25)]
        add(
            "high",
            "Unusually high earnings promised for simple online activity",
            evidence.strip(),
            "The message links low-effort digital tasks to a specific recurring income promise. This is associated with task-earning scam patterns; the claim and platform need independent verification."
        )

    # Task/job offers with guaranteed income or easy-money language.
    easy_money = re.search(
        r"\b(guaranteed income|easy money|earn from home|work from home|"
        r"no experience required|instant income|daily income)\b",
        lower
    )
    if easy_money and (activity or earning):
        add(
            "elevated",
            "Easy-income or task-work recruitment language",
            easy_money.group(0),
            "This wording can appear in legitimate advertising too, but should be checked for unrealistic promises, deposits, recruitment pressure and withdrawal conditions."
        )

    # Threats or artificial urgency, especially when paired with account/payment action.
    urgency = re.search(
        r"\b(within \d+ minutes?|immediately|urgent|final warning|"
        r"account will be blocked|account will be suspended|"
        r"connection will be disconnected|legal action|arrest warrant)\b",
        lower
    )
    action_request = re.search(
        r"\b(click|pay|verify|update|submit|call|download|install|"
        r"transfer|send|share|reply)\b",
        lower
    )
    if urgency and action_request:
        add(
            "high",
            "Urgency or threat combined with a requested action",
            (urgency.group(0) + " … " + action_request.group(0)),
            "Pressure to act quickly can prevent independent verification. Check the request through the organisation's official app or website."
        )

    # Prize / reward claims tied to a fee or personal action.
    prize = re.search(
        r"\b(you (?:have )?won|you are the winner|congratulations.{0,35}(?:prize|reward|cash|gift)|"
        r"claim your prize|lucky winner)\b",
        lower
    )
    if prize and (upfront or action_request):
        add(
            "high",
            "Prize or reward claim with a follow-up action",
            prize.group(0),
            "Unexpected prizes that require fees, payment, credentials or urgent action are a common fraud pattern."
        )

    # Suspicious link is a reason to inspect, not proof on its own.
    if indicators.get("URLs"):
        add(
            "review",
            "Link included in the message",
            ", ".join(indicators["URLs"][:3]),
            "A link is not automatically malicious. Its actual domain, redirects and reputation must be checked before trusting it."
        )

    # Recognise common neutral notification contexts only when stronger red flags are absent.
    if not findings:
        if re.search(r"\botp\b", lower) and re.search(
            r"\b(do not share|don't share|never share|for login|verification code)\b", lower
        ) and not re.search(r"\b(share|send|tell|provide|forward)\b.{0,35}\botp\b", lower):
            safe_context = "A one-time code notification with a warning not to disclose the code."
        elif re.search(r"\b(account|a/c)\b", lower) and re.search(
            r"\b(credited|debited|has been credited|has been debited)\b", lower
        ) and not re.search(r"\b(click|share|send|verify|pay|call)\b", lower):
            safe_context = "A routine account transaction notification without an action request."
        elif re.search(r"\b(parcel|package|shipment)\b", lower) and re.search(
            r"\b(shipped|dispatched|expected delivery|out for delivery)\b", lower
        ) and not re.search(r"\b(pay|fee|click|link|otp|verify)\b", lower):
            safe_context = "A routine delivery-status update without a payment or credential request."
        elif re.search(r"\belectricity bill\b", lower) and re.search(
            r"\b(due|due date|bill amount)\b", lower
        ) and not re.search(r"\b(disconnect|pay now|click|link|otp|verify)\b", lower):
            safe_context = "A routine bill reminder without a threat or suspicious payment instruction."
        elif re.search(r"\b(appointment is confirmed|appointment confirmed|reminder: your appointment)\b", lower):
            safe_context = "A routine appointment confirmation."
        elif re.search(r"\b(shortlisted|interview round|interview is scheduled)\b", lower) and not re.search(
            r"\b(registration fee|joining fee|deposit|pay|recharge)\b", lower
        ):
            safe_context = "A routine recruitment update without an upfront payment request."

    # Separate ordinary marketing from fraud where the text only contains a promotion.
    promotional = bool(re.search(
        r"\b(discount|off on|buy one get one|bogo|sale|special offer|"
        r"shop now|new collection|newsletter|promotional offer)\b",
        lower
    ))
    if promotional and not findings:
        return {
            "classification": "SPAM / PROMOTIONAL",
            "level": "Low concern",
            "summary": "Promotional language detected; no clear fraud behaviour is established by the supplied text.",
            "findings": [],
            "safe_context": None,
            "next_steps": [
                "Ignore or unsubscribe if the promotion is unwanted.",
                "Do not follow links or provide payment details unless you independently trust the seller."
            ],
            "limitations": "This is a text-only assessment. It does not authenticate the sender, business or link."
        }

    critical_count = sum(item["level"] == "critical" for item in findings)
    high_count = sum(item["level"] == "high" for item in findings)
    elevated_count = sum(item["level"] == "elevated" for item in findings)

    if critical_count or (high_count and any(
        item["title"] == "Upfront payment or money-release condition" for item in findings
    )):
        classification = "FRAUD"
        level = "High concern"
        summary = "The message contains a strong high-risk behaviour pattern. Do not comply until independently verified."
    elif high_count:
        classification = "SUSPICIOUS"
        level = "High concern"
        summary = "The message contains a high-risk behavioural pattern. Investigate the offer and verify the organisation independently before acting."
    elif elevated_count:
        classification = "SUSPICIOUS"
        level = "Elevated concern"
        summary = "The message contains behaviour associated with scam patterns. More context and independent verification are needed."
    elif findings:
        classification = "NEEDS REVIEW"
        level = "Review recommended"
        summary = "An indicator needs checking, but the supplied text alone does not establish fraud."
    elif safe_context:
        classification = "BENIGN"
        level = "Lower concern"
        summary = safe_context
    else:
        classification = "INSUFFICIENT CONTEXT"
        level = "Undetermined"
        summary = "The supplied text does not contain enough evidence for a reliable safety conclusion."

    if classification == "FRAUD INDICATORS":
        next_steps = [
            "Do not pay, deposit, recharge or share OTPs, PINs or passwords.",
            "Verify the organisation using contact details from its official website or app.",
            "If money or credentials have already been shared, contact the bank or service provider immediately."
        ]
    elif classification == "SUSPICIOUS":
        next_steps = [
            "Do not pay an upfront fee or deposit to access a job, task or promised earnings.",
            "Check the company, platform and withdrawal terms independently.",
            "Do not install an app or open a link supplied by an unverified sender."
        ]
    elif classification == "NO STRONG SCAM INDICATORS":
        next_steps = [
            "The wording looks consistent with a routine notification, but this does not authenticate the sender.",
            "Use the official app or website if you need to take action."
        ]
    else:
        next_steps = [
            "Check the sender identity and any requested action through an independent official channel.",
            "Do not share sensitive information or make a payment while uncertain."
        ]

    return {
        "classification": classification,
        "level": level,
        "summary": summary,
        "findings": findings,
        "safe_context": safe_context,
        "next_steps": next_steps,
        "limitations": "This is a transparent text-pattern assessment, not a probability, verified attribution or live reputation check."
    }


# =========================================================
# MULTILINGUAL IMAGE OCR
# =========================================================

@st.cache_resource(show_spinner=False, max_entries=1)
def load_ocr_reader(language_codes, allow_download=False):
    """Load EasyOCR once; model downloads require an explicit user choice."""
    import easyocr
    return easyocr.Reader(list(language_codes), gpu=False, download_enabled=allow_download)

def extract_text_from_image(uploaded_file, language_codes, allow_download=False):
    """
    OCR with bounding-box grouping to preserve reading order and punctuation.
    Retains sender phone numbers, email addresses, links and numbers in messages.
    """
    image_bytes = uploaded_file.getvalue()
    return extract_ocr_text(
        image_bytes,
        language_codes,
        lambda codes: load_ocr_reader(tuple(codes), allow_download),
        mode=st.session_state.get("ocr_mode", "single"),
    )


# =========================================================
# HEADER
# =========================================================

if "home_advisory" not in st.session_state:
    st.session_state["home_advisory"] = initialize_home_advisory()
st.session_state.setdefault("home_advisory_panel_dismissed", False)
st.session_state.setdefault("launch_advisory_dismissed", False)
advisory = st.session_state.get("home_advisory")
launch_advisory_open = not st.session_state.get("launch_advisory_dismissed", False)

with st.container(key="brand_header"):
    left, right = st.columns([0.52, 3], vertical_alignment="center")

    with left:
        with st.container(key="brand_logo"):
            st.markdown(
                f'<img src="{LOGO_SVG_DATA_URI}" alt="{ui_text("NULLYSIS N mark")}" width="64" height="50" style="object-fit:contain">',
                unsafe_allow_html=True,
            )

    if not launch_advisory_open:
        with right:
            with st.container(key="header_controls"):
                with st.container(horizontal=True, horizontal_alignment="right", vertical_alignment="center", gap="small", wrap=True):
                    if HINDI_UI_ENABLED:
                        language_widget_key = "header_language_selector"
                        seed_selector_state(language_widget_key, "ui_language", "English")
                        st.segmented_control(
                            ui_text("Language"),
                            options=("English", "हिन्दी"),
                            key=language_widget_key,
                            on_change=sync_language_selection,
                            args=(language_widget_key,),
                            label_visibility="collapsed",
                            help=ui_text("Language"),
                            width="content",
                        )
                    country_widget_key = "header_country_selector"
                    st.button(
                        ui_text("🇮🇳 India"), key="header_pinned_india",
                        help=ui_text("Quickly switch reporting guidance to India."),
                        width="content" if HINDI_UI_ENABLED else "stretch",
                        on_click=select_india,
                        args=(country_widget_key,),
                    )
                    seed_selector_state(country_widget_key, "reporting_country", "IN")
                    st.selectbox(ui_text("Reporting country"), options=COUNTRY_CODES,
                        format_func=lambda code: f"{COUNTRY_NAMES[code]} ({code})",
                        key=country_widget_key,
                        on_change=sync_country_selection,
                        args=(country_widget_key,),
                        help=ui_text("Search all ISO-listed countries. India is always available with the pinned button."),
                        label_visibility="collapsed", width="stretch")

# =========================================================
# NAVIGATION
# =========================================================

TAB_HOME = ui_text("⌂  Home")
TAB_INVESTIGATE = ui_text("⌕  Investigate")
TAB_URL_SCAN = ui_text("↗  Scan a URL")
TAB_REPORTING = ui_text("◎  Reporting directory")
TAB_INTELLIGENCE = ui_text("◈  Global Intelligence")
TAB_LEARN = ui_text("▤  Learn & Protect")
home_tab, investigate_tab, url_scan_tab, reporting_tab, intelligence_tab, learn_tab = st.tabs([
    TAB_HOME, TAB_INVESTIGATE, TAB_URL_SCAN, TAB_REPORTING, TAB_INTELLIGENCE, TAB_LEARN
], default=TAB_HOME, key="main_tabs", on_change="rerun")

if launch_advisory_open:
    render_launch_advisory()


# =========================================================
# HOME
# =========================================================

with home_tab:
    if advisory and not launch_advisory_open and not st.session_state.get("home_advisory_panel_dismissed", False):
        render_home_advisory(advisory)

    animate_home_wordmark = (
        st.session_state.get("launch_advisory_dismissed", False)
        and not st.session_state.get("home_brand_animation_seen", False)
    )
    home_brand_letters = "".join(
        f'<span class="home-brand-letter" style="--letter-index:{index}">{letter}</span>'
        for index, letter in enumerate("NULLYSIS")
    )
    home_brand_animation_class = " is-animated" if animate_home_wordmark else ""
    st.markdown(
        f'<div class="home-brand-wordmark{home_brand_animation_class}" role="img" aria-label="NULLYSIS">'
        f'<span aria-hidden="true">{home_brand_letters}<span class="home-brand-dot">.</span></span></div>',
        unsafe_allow_html=True,
    )
    if animate_home_wordmark:
        st.session_state["home_brand_animation_seen"] = True

    with st.container(key="home_hero"):
        hero_copy, hero_visual = st.columns([1, 1.2], gap="large", vertical_alignment="center")
        with hero_copy:
            st.markdown(
                f'<div class="home-hero-title">{ui_text("Understand the message.<br>Know your next step.")}</div>'
                f'<p class="home-hero-copy">{ui_text("Analyse a message or screenshot, check suspicious links safely, and get practical next steps.")}</p>',
                unsafe_allow_html=True,
            )
            with st.container(key="home_actions", horizontal=True, horizontal_alignment="left", vertical_alignment="center", gap="small"):
                st.button(ui_text("Start investigation"), key="home_start_investigation", type="primary", icon=":material/search:",
                          on_click=navigate_to_tab, args=(TAB_INVESTIGATE,))
                with st.container(key="home_actions_secondary"):
                    st.button(ui_text("Scan a URL"), key="home_scan_url", icon=":material/link:",
                              on_click=navigate_to_tab, args=(TAB_URL_SCAN,))
            st.caption(ui_text("Message evidence stays distinct from public-source checks."))
        with hero_visual:
            st.markdown(
        f'<img class="threat-network-illustration" src="{threat_network_svg_data_uri("hi" if HINDI_UI_ENABLED and st.session_state.get("ui_language") == "हिन्दी" else "en")}" alt="{ui_text("A world map linking evidence markers for suspicious links, impersonated identities, phishing email and phone scams")}">',
                unsafe_allow_html=True,
            )

    st.markdown(
        f'<div class="capability-strip" aria-label="{ui_text("NULLYSIS capabilities")}">'
        f'<article class="capability-item"><div class="capability-symbol">⌕</div><div class="capability-title">{ui_text("Read the message")}</div><div class="capability-copy">{ui_text("Understand the request, pressure and evidence in context.")}</div></article>'
        f'<article class="capability-item"><div class="capability-symbol">↗</div><div class="capability-title">{ui_text("Check a link safely")}</div><div class="capability-copy">{ui_text("Inspect indicators without loading page content or scripts.")}</div></article>'
        f'<article class="capability-item"><div class="capability-symbol">◎</div><div class="capability-title">{ui_text("Find a response path")}</div><div class="capability-copy">{ui_text("See relevant reporting routes and practical next steps.")}</div></article>'
        '</div>', unsafe_allow_html=True,
    )

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown(f'<div class="eyebrow">{ui_text("GLOBAL SITUATIONAL AWARENESS")}</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="section-heading">{ui_text("Know what is happening.")}</div>', unsafe_allow_html=True)
    st.write(ui_text("Explore current advisories from public cybersecurity agencies and technical response teams."))
    st.button(ui_text("Explore global advisories"), key="home_open_intelligence", icon=":material/public:",
              on_click=navigate_to_tab, args=(TAB_INTELLIGENCE,))


# =========================================================
# INVESTIGATE
# =========================================================

with investigate_tab:

    # Apply OCR text before the keyed text-area widget is created.
    # Streamlit does not allow changing a widget's own session-state key
    # after that widget has been instantiated in the current run.
    if "pending_ocr_text" in st.session_state:
        st.session_state["investigation_message"] = st.session_state.pop(
            "pending_ocr_text"
        )
        st.session_state["investigation_source"] = "screenshot_ocr"
        st.session_state["ocr_extraction_notice"] = ui_text("OCR extracted this text locally. Review and correct it before analysis; links, characters and numbers may be misread.")

    st.markdown(
        f'<div class="eyebrow">{ui_text("MESSAGE INVESTIGATION")}</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        f'<div class="section-heading">{ui_text("Investigate a message")}</div>',
        unsafe_allow_html=True
    )
    st.write(
        ui_text("Paste a message or extract text from a screenshot, then analyse the text and its indicators.")
    )

    text_column, image_column = st.columns([3, 1], gap="medium")

    with text_column:
        message = st.text_area(
            ui_text("Extracted text from screenshot (review and edit before analysis)") if st.session_state.get("investigation_source") == "screenshot_ocr" else ui_text("Write or paste your message"),
            height=210,
            placeholder=ui_text("Type or paste a suspicious SMS, WhatsApp message or email..."),
            key="investigation_message",
            max_chars=50000,
        )

    with image_column:
        st.markdown(f"#### {ui_text('Add image')}")
        with st.container(key="evidence_upload_zone"):
            st.markdown(
                f'<div class="evidence-upload-prompt">'
                f'<div class="evidence-upload-icon" aria-hidden="true">⌕</div>'
                f'<strong>{escape(ui_text("Drop your evidence here"))}</strong>'
                f'<p>{escape(ui_text("Upload a suspicious message, screenshot or conversation image for analysis."))}</p>'
                f'</div>',
                unsafe_allow_html=True,
            )
            uploaded_image = st.file_uploader(
                ui_text("Choose an image"),
                type=["png", "jpg", "jpeg"],
                accept_multiple_files=False,
                max_upload_size=10,
                key="evidence_image_upload",
                help=ui_text("PNG · JPG · JPEG. Upload one screenshot containing the message."),
            )
            st.caption(ui_text("PNG · JPG · JPEG"))
            st.caption(ui_text("Your image stays in session memory and is not saved by NULLYSIS."))
            ocr_labels = {
                code: ui_text(label) for code, label in OCR_LANGUAGE_LABELS.items()
            }
            selected_ocr_mode = st.session_state.get("ocr_language_mode", "auto")
            if selected_ocr_mode not in ocr_labels:
                selected_ocr_mode = "auto"
            st.session_state["ocr_language_mode"] = selected_ocr_mode
            # The selector carries the current translated label while the
            # stable language code remains in application state.
            st.session_state["ocr_language_selector"] = ocr_labels[selected_ocr_mode]
            selected_ocr_label = st.selectbox(
                ui_text("Image Text Language"),
                options=tuple(ocr_labels.values()),
                key="ocr_language_selector",
                on_change=sync_ocr_language_selection,
                help=ui_text("Choose the language used in the screenshot. Automatic Detection supports English and Hindi."),
                width="stretch",
            )
            ocr_language = next(
                code for code, label in ocr_labels.items() if label == selected_ocr_label
            )
            ocr_settings = {
                "auto": (("en", "hi"), "auto"),
                "en": (("en",), "single"),
                "hi": (("hi",), "single"),
                "mixed": (("en", "hi"), "mixed"),
            }
            ocr_languages, ocr_mode = ocr_settings[ocr_language]
            st.session_state["ocr_mode"] = ocr_mode

        image_validation = None
        if uploaded_image is not None:
            image_bytes = uploaded_image.getvalue()
            image_validation = validate_image_bytes(image_bytes)
            if image_validation["valid"]:
                st.image(image_bytes, caption=ui_text("Screenshot held in memory for this session"), width="stretch", alt=ui_text("Uploaded message screenshot"))
                st.markdown(
                    f'<div class="evidence-upload-meta">{escape(uploaded_image.name)} · '
                    f'{image_validation["bytes"] / 1024:.1f} KB</div>',
                    unsafe_allow_html=True,
                )
            else:
                st.error(ui_text(image_validation["reason"]), title=ui_text("Image not processed"))

            st.caption(ui_text("Screenshot text is read locally. Review OCR results because image text can be misread."))
            replace_column, remove_column = st.columns(2, vertical_alignment="center")
            with replace_column:
                st.button(
                    ui_text("Replace image"), key="replace_evidence_image",
                    on_click=clear_evidence_image, width="stretch",
                    disabled=not image_validation["valid"],
                )
            with remove_column:
                st.button(
                    ui_text("Remove image"), key="remove_evidence_image",
                    on_click=clear_evidence_image, width="stretch",
                    disabled=not image_validation["valid"],
                )
            if st.button(ui_text("Extract text from screenshot"), key="extract_evidence_ocr", width="stretch",
                          disabled=not image_validation["valid"]):
                st.session_state.pop("ocr_extraction_notice", None)
                try:
                    with st.spinner(
                        ui_text("Reading the screenshot locally...")
                    ):
                        extracted_text = extract_text_from_image(
                            uploaded_image, ocr_languages, allow_download=False
                        ).strip()

                    if extracted_text:
                        st.session_state["pending_ocr_text"] = extracted_text
                        st.rerun()
                    else:
                        st.warning(
                            ui_text("No readable text was found. Try a clearer image or another language.")
                        )
                except ImportError:
                    st.error(
                        ui_text("Optional OCR is unavailable because EasyOCR is not installed. You can paste the message text instead.")
                    )
                except (FileNotFoundError, RuntimeError) as error:
                    st.error(ui_text("Automatic English/Hindi OCR is unavailable on this device ({error_type}). No image text was inferred; paste the message instead.").format(error_type=type(error).__name__))
                except Exception as error:
                    message = str(error).lower()
                    if "model" in message and ("missing" in message or "download" in message or "not found" in message):
                        st.error(ui_text("Automatic English/Hindi OCR is unavailable on this device. No image text was inferred; paste the message instead."))
                    else:
                        st.error(ui_text("OCR could not process this image ({error_type}). Try a clearer screenshot. The screenshot was not saved by NULLYSIS.").format(error_type=type(error).__name__))
            if st.session_state.get("ocr_extraction_notice"):
                st.success(st.session_state["ocr_extraction_notice"])
        else:
            st.caption(ui_text("No image? Just write or paste your message."))

    action_labels = {
        "received_only": ui_text("Only received the message"),
        "clicked_link": ui_text("Clicked a link"),
        "entered_credentials": ui_text("Entered a password or login details"),
        "shared_personal_info": ui_text("Entered personal or identity details"),
        "shared_payment_details": ui_text("Entered card or banking details"),
        "shared_otp": ui_text("Shared an OTP"),
        "shared_upi_pin": ui_text("Shared a UPI/PIN"),
        "installed_apk": ui_text("Installed an app/APK"),
        "paid_money": ui_text("Transferred or paid money"),
    }
    selected_actions = st.multiselect(
        ui_text("What have you done so far? (optional)"), options=list(action_labels),
        format_func=lambda value: action_labels[value],
        help=ui_text("This changes the safety steps shown. Leave blank if you only received the message."),
        key="investigation_actions",
    )
    country_code = st.session_state.get("reporting_country", "IN")
    source_code = st.session_state.get("investigation_source", "pasted_text")


    analyse_clicked = st.button(ui_text("Analyse Message →"), width="stretch", key="analyse_investigation")
    if analyse_clicked:
        if not message.strip():
            st.warning(ui_text("Please enter a message or extract text from an image."))
        elif not UNIFIED_MODEL_PATH.is_file():
            st.error(ui_text("The unified intelligence engine is not installed. The analysis could not run."))
        else:
            try:
                load_runtime_secrets()
                with st.spinner(ui_text("Reviewing message evidence…")):
                    engine = load_unified_engine()
                    cache = load_intelligence_cache()
                    investigation = run_investigation(
                        engine=engine, mode="message", text=message,
                        user_actions=selected_actions, country=country_code,
                        enable_network=True, cache=cache, input_source=source_code,
                        include_model_diagnostics=feature_enabled("NULLYSIS_ENABLE_MODEL_DIAGNOSTICS"),
                        include_research_shadow=feature_enabled("NULLYSIS_ENABLE_MURIL_SHADOW"),
                    )
                    if investigation.get("status") == "error":
                        raise RuntimeError("central investigation service returned an error")
                    report = AnalysisReport.model_validate(investigation["analysis"])
                    results = investigation["model_signals"]["production_unified"]["heads"]
                    shadow = investigation["model_signals"].get(
                        "muril_research_shadow", {"status": "disabled", "production_verdict": None}
                    )
                    diagnostic_models = investigation["model_signals"].get("diagnostic_models")
                st.session_state["last_investigation"] = {
                    "signature": investigation_signature(message, source_code, selected_actions),
                    "report": report, "model_signals": results,
                    "research_shadow": shadow, "diagnostic_models": diagnostic_models,
                    "investigation": investigation, "public_context": None,
                }
            except Exception as error:
                st.error(ui_text("Analysis could not complete ({error_type}). Please retry; no result was saved.").format(error_type=type(error).__name__),
                         title=ui_text("Investigation unavailable"))

    current_signature = investigation_signature(message, source_code, selected_actions)
    result_state = st.session_state.get("last_investigation")
    if result_state and result_state.get("signature") != current_signature:
        st.session_state.pop("last_investigation", None)
        st.session_state.pop("feedback_consent", None)
        result_state = None

    if result_state:
        report = result_state["report"]
        results = result_state["model_signals"]
        risk = report.risk
        risk_payload = None
        risk_meter = None
        try:
            risk_payload = risk_intelligence_payload(risk, report)
            risk_meter = risk_meter_html(risk_payload, translate=ui_text)
            st.html(risk_meter)
        except Exception as error:
            # Do not log the message, evidence, risk values, or payload contents.
            # Exception tokens that also occur in submitted text are redacted.
            frames = "".join(traceback.format_tb(error.__traceback__))
            payload_field_types = (
                {key: type(value).__name__ for key, value in risk_payload.items()}
                if isinstance(risk_payload, dict) else None
            )
            safe_payload_values = (
                {key: risk_payload.get(key) for key in ("level", "active_index", "index_score")}
                if isinstance(risk_payload, dict) else None
            )
            ui_language = st.session_state.get("ui_language", "English")
            LOGGER.error(
                "Risk Meter rendering failed: exception_type=%s exception_detail=%s risk_type=%s risk_field_types=%s report_type=%s payload_type=%s payload_field_types=%s payload_safe_values=%s translator_type=%s ui_language=%s meter_arg_type=%s meter_arg_length=%s st_html_callable_type=%s\n%s",
                type(error).__name__, safe_risk_error_detail(error, message),
                type(risk).__name__,
                {key: type(value).__name__ for key, value in risk.items()} if isinstance(risk, dict) else None,
                type(report).__name__, type(risk_payload).__name__, payload_field_types,
                safe_payload_values, type(ui_text).__name__, ui_language,
                type(risk_meter).__name__, len(risk_meter) if isinstance(risk_meter, str) else None,
                type(st.html).__name__, frames,
            )
            raise
        country_name = COUNTRY_NAMES.get(country_code, country_code)
        reporting = find_reporting_options(country_code)
        first_teams = ({} if reporting.get("routes") else lookup_first_incident_teams(country_code))
        reporting_view = reporting_presentation(country_name, reporting, first_teams)
        response = report.response
        if response.get("country") != country_code:
            from src.intelligence_v2.layers.l7_response import respond
            l3_result = report.layers["L3"].findings[0]
            response = respond(risk, l3_result, selected_actions, country_code)

        st.divider()
        st.markdown(f"### {ui_text('Investigation result')}")
        with st.container(border=True):
            result_column, reporting_column = st.columns([1.7, 1], gap="large")
            with result_column:
                st.markdown(f"## {ui_text(risk['verdict'])}")
                st.markdown(f'<div class="result-category">{escape(ui_text(risk_payload["category"]))}</div>', unsafe_allow_html=True)
                st.markdown(f'<p class="result-explanation">{escape(ui_text(risk_payload["reason"]))}</p>', unsafe_allow_html=True)
                evidence_quotes = []
                for observed in risk.get("observed_evidence", []):
                    for span in observed.get("evidence_spans", []):
                        quote = str(span.get("text", "")).strip()
                        if quote and quote not in evidence_quotes:
                            evidence_quotes.append(quote)
                if evidence_quotes:
                    st.markdown(f"**{ui_text('What stood out in the message')}**")
                    for quote in evidence_quotes[:3]:
                        st.text(f'“{quote}”')
                st.markdown(f"**{ui_text('What to do next')}**")
                for step in response.get("recommended_steps", [])[:3]:
                    st.markdown(f"- {ui_text(step)}")

            with reporting_column:
                st.markdown(f'<div class="reporting-assistance"><h4>{ui_text("Reporting assistance")}</h4></div>', unsafe_allow_html=True)
                if reporting.get("routes"):
                    route = reporting_view["route"]
                    if country_code == "IN":
                        st.markdown(f"**{ui_text('India cybercrime helpline · 1930')}**")
                        st.link_button(ui_text("Open the official cybercrime portal"), "https://cybercrime.gov.in/", width="stretch")
                    else:
                        st.markdown(f'**{route["name"]}**')
                        if route.get("contact"):
                            st.write(f'{ui_text("Official cybercrime/fraud helpline")}: {route["contact"]}')
                        if route.get("email"):
                            st.write(f'{ui_text("Official reporting email")}: {route["email"]}')
                        if route.get("website"):
                            st.link_button(ui_text("Open {agency} reporting service").format(agency=route["name"]), route["website"], width="stretch")
                        if route.get("source_url"):
                            st.caption(f'{ui_text("Official source")} · {ui_text("Verified").lower()} {route.get("verification_date") or ui_text("date unavailable")}: [{route["source_url"]}]({route["source_url"]})')
                st.link_button(ui_text("Find official scam reporting assistance in {country}").format(country=country_name),
                               reporting_view["search_url"], width="stretch")

                st.divider()
                st.markdown(f"#### {ui_text('Technical incident-response teams')}")
                st.caption(ui_text("Optional FIRST directory lookup. These are technical response contacts, not necessarily police or citizen complaint services."))
                directory_record = country_record(country_code) or {}
                for contact in directory_record.get("technical_response_contacts", []):
                    with st.container(border=True):
                        st.markdown(f"**{contact['name']}**")
                        if contact.get("phone"):
                            st.write(f"{ui_text('Phone')}: {contact['phone']}")
                        if contact.get("email"):
                            st.write(f"{ui_text('Email')}: [{contact['email']}](mailto:{contact['email']})")
                        if contact.get("website"):
                            st.link_button(ui_text("Open technical team site"), contact["website"], width="stretch")
                        st.caption(f"{ui_text('Listed in FIRST public team directory')} · {ui_text('retrieved')} {contact.get('retrieved_on', ui_text('date unavailable'))} · [{ui_text('Source')}]({contact['source_url']})")

                first_state = st.session_state.get("first_team_result", {})
                if st.button(ui_text("Check FIRST incident-response teams"), key="check_first_teams", width="stretch"):
                    with st.spinner(ui_text("Checking the public incident-response directory…")):
                        first_state = {
                            "country": country_code,
                            "result": lookup_first_incident_teams(country_code),
                        }
                        st.session_state["first_team_result"] = first_state
                if first_state.get("country") == country_code:
                    first_result = first_state.get("result", {})
                elif not reporting.get("routes"):
                    first_result = first_teams
                else:
                    first_result = {}
                if first_result.get("status") == "available":
                    for team in first_result.get("teams", []):
                        with st.container(border=True):
                            st.markdown(f"**{team['name']}**")
                            if team.get("contact"):
                                st.write(f"{ui_text('Phone')}: {team['contact']}")
                            if team.get("phone"):
                                st.write(f"{ui_text('Listed phone')}: {team['phone']}")
                            if team.get("email"):
                                st.write(f"{ui_text('Email')}: [{team['email']}](mailto:{team['email']})")
                            if team.get("website"):
                                st.link_button(ui_text("Open technical team site"), team["website"], width="stretch")
                            st.caption(f"{ui_text(team['role_note'])} · [FIRST {ui_text('Source')}]({team['source_url']})")
                elif first_result.get("status") == "unavailable":
                    st.caption(ui_text("FIRST could not be reached. National routes above remain available; no contact was inferred."))
                elif first_result.get("status") == "no_listed_teams":
                    st.caption(ui_text("No matching national/government incident-response team is listed in FIRST for this country."))

        # Public research is a separate, opt-in panel. Queries use only generic
        # pattern labels, never the submitted text or extracted indicators.
        public_patterns = patterns_from_report(report)
        if public_patterns:
            with st.expander(ui_text("See Similar Results"), expanded=False):
                st.caption(ui_text("General pattern research, separate from message evidence. A related headline does not confirm an incident or campaign connection."))
                public_context = result_state.get("public_context")
                if public_context is None:
                    if st.button(ui_text("Search public guidance by pattern"), key="message_public_research"):
                        with st.spinner(ui_text("Searching public reports using pattern labels only…")):
                            result_state["public_context"] = lookup_public_context(
                                public_patterns, cache=load_intelligence_cache())
                        public_context = result_state["public_context"]
                if public_context:
                    for explanation in public_context.get("explanations", []):
                        st.write(ui_text(explanation))
                    for article in public_context.get("articles", []):
                        st.markdown(f"**{article['title']}**")
                        st.caption(f"{article.get('publisher', 'Publisher unavailable')} · {article.get('date_label', ui_text('Date unavailable'))} · {ui_text(article.get('classification', 'Related coverage'))}")
                        st.caption(ui_text(article.get("summary", "Headline relevance only; details were not independently verified.")))
                        st.link_button(ui_text("Open source article"), article["url"], key=f"message_article_{hashlib.sha256(article['url'].encode()).hexdigest()[:12]}")
                    if not public_context.get("articles"):
                        st.caption(ui_text(public_context.get("message", "No similar public reports were found. This does not mean the message is safe.")))

        queued_hash = st.session_state.get("feedback_sample_hash")
        queued_signature = st.session_state.get("feedback_sample_signature")
        feedback_enabled = feature_enabled("NULLYSIS_ENABLE_FEEDBACK_QUEUE", default=False)
        if feedback_enabled or queued_hash:
            feedback_open = bool(queued_hash or st.session_state.get("feedback_consent", False))
            with st.expander(ui_text("Optional feedback for human review"), expanded=feedback_open):
                if not feedback_enabled:
                    st.caption(ui_text("Feedback submission is disabled in this deployment. Routine analysis does not store the submitted message."))
                else:
                    st.write(ui_text("NULLYSIS does not save messages for routine analysis. If you opt in, a redacted copy is added to this app instance's pending review queue for up to 30 days. It is not a verified label and is never used for automatic training."))
                    if queued_hash:
                        if queued_signature == current_signature:
                            st.success(ui_text("Your sample is queued as pending review; it has not been labelled or used for training."))
                        else:
                            st.info(ui_text("A previous sample from this session is still pending. Withdraw it before sharing another sample."))
                        if st.button(ui_text("Withdraw my pending sample"), key="feedback_withdraw"):
                            st.session_state["feedback_withdrawn"] = _withdraw_review_sample(
                                queued_hash, st.session_state.get("feedback_session_key", ""))
                            st.session_state.pop("feedback_sample_hash", None)
                            st.session_state.pop("feedback_sample_signature", None)
                            if st.session_state["feedback_withdrawn"]:
                                st.success(ui_text("Your pending sample was withdrawn."))
                            else:
                                st.info(ui_text("The pending sample was already removed or is no longer available."))
                    else:
                        consent = st.checkbox(ui_text("I consent to share a redacted copy for human review"), key="feedback_consent")
                        if st.button(ui_text("Request human review"), key="feedback_submit", disabled=not consent):
                            try:
                                if "feedback_session_key" not in st.session_state:
                                    st.session_state["feedback_session_key"] = secrets.token_urlsafe(24)
                                feedback = _submit_review_sample(
                                    message, uncertain=risk["verdict"] in {"SUSPICIOUS", "INSUFFICIENT EVIDENCE"},
                                    session_key=st.session_state["feedback_session_key"],
                                    input_source=source_code,
                                    model_verdict=risk["verdict"],
                                )
                                if feedback["status"] == "queued_for_human_review":
                                    st.session_state["feedback_sample_hash"] = feedback["sample_sha256"]
                                    st.session_state["feedback_sample_signature"] = current_signature
                                    st.rerun()
                                elif feedback["status"] == "duplicate_not_added":
                                    st.info(ui_text("An equivalent redacted sample is already in the pending queue."))
                            except Exception as error:
                                st.error(ui_text("Feedback could not be queued ({error_type}). Your analysis result is unchanged.").format(error_type=type(error).__name__))

        if os.environ.get("NULLYSIS_DEV_DIAGNOSTICS", "").strip() == "1":
            from app.dev_diagnostics import render as render_dev_diagnostics
            render_dev_diagnostics(st, results, report, risk, result_state.get("research_shadow"))
    elif st.session_state.get("feedback_sample_hash"):
        st.info(ui_text("A previously shared redacted sample remains pending. It is not a verified label or training data."))
        if st.button(ui_text("Withdraw my pending sample"), key="feedback_withdraw"):
            removed = _withdraw_review_sample(
                st.session_state["feedback_sample_hash"],
                st.session_state.get("feedback_session_key", ""),
            )
            st.session_state.pop("feedback_sample_hash", None)
            st.session_state.pop("feedback_sample_signature", None)
            st.success(ui_text("Pending sample withdrawn.") if removed else ui_text("Pending sample was already removed."))



with url_scan_tab:
    st.divider()
    st.markdown(f"### {ui_text('Scan a URL')}")
    st.write(ui_text("Check one link without pasting the message. NULLYSIS checks public DNS, redirects using HEAD requests, TLS, domain registration and available threat feeds. It never loads page content or runs scripts."))
    with st.expander(ui_text("Privacy and scan limits"), expanded=False):
        st.caption(ui_text("The URL hostname may be sent to public DNS and RDAP. HEAD requests send the URL path to redirect hosts. URL reputation may use configured sources. Do not scan a URL you do not want disclosed to those services."))
    with st.form("standalone_url_scan_form", border=False):
        url_to_scan = st.text_input(ui_text("URL to scan"), placeholder="https://example.com/path", key="standalone_url")
        claimed_organisation = st.text_input(ui_text("Claimed organisation (optional)"), placeholder=ui_text("Enter the name shown in the message"), key="url_claimed_org")
        scan_submitted = st.form_submit_button(ui_text("Scan URL"), width="stretch")
    if scan_submitted:
        st.session_state.pop("standalone_url_scan_error", None)
        st.session_state.pop("standalone_url_scan_report", None)
        try:
            with st.spinner(ui_text("Checking DNS, redirects, TLS and available threat sources…")):
                load_runtime_secrets()
                investigation = run_investigation(
                    engine=load_unified_engine(), mode="url", url=url_to_scan,
                    claimed_organisation=claimed_organisation,
                    country=st.session_state.get("reporting_country", "IN"),
                    enable_network=True, cache=load_intelligence_cache(),
                )
                result = investigation.get("url_scan") or {}
                st.session_state["standalone_url_investigation"] = investigation
                if result.get("status") in {"invalid", "unavailable", "not_run"}:
                    st.session_state["standalone_url_scan_error"] = result.get("error") or result.get("reason") or "URL scan was unavailable."
                else:
                    st.session_state["standalone_url_scan_report"] = result
                patterns = ["click_link"] if result.get("overall") == "source_listed_match" else []
                st.session_state["standalone_url_context"] = lookup_public_context(
                    patterns, cache=load_intelligence_cache()) if patterns else None
                st.session_state["standalone_url_reporting"] = find_reporting_options(
                    st.session_state.get("reporting_country", "IN"))
        except URLScanError as error:
            st.session_state["standalone_url_scan_error"] = str(error)
        except Exception as error:
            st.session_state["standalone_url_scan_error"] = ui_text("The scan could not complete ({error_type}). No page content was executed.").format(error_type=type(error).__name__)
    if st.session_state.get("standalone_url_scan_error"):
        st.error(ui_text(st.session_state["standalone_url_scan_error"]), title=ui_text("URL scan unavailable"))
    scan_report = st.session_state.get("standalone_url_scan_report")
    if scan_report:
        if scan_report["overall"] == "source_listed_match":
            st.error(ui_text("A threat source listed this exact URL. Check the source match and retrieval time below."), title=ui_text("Threat source match"))
        elif scan_report["dns"]["status"] == "blocked_private_or_reserved":
            st.warning(ui_text("The URL resolved to a private or reserved address. No HTTP request was made."), title=ui_text("Scan blocked"))
        else:
            st.info(ui_text("No confirmed threat-feed match was returned. This is inconclusive and does not mean the URL is safe."), title=ui_text("Inconclusive scan"))
        dns_col, tls_col, reputation_col = st.columns(3)
        dns_col.metric(ui_text("Public DNS"), ui_text(scan_report["dns"]["status"]))
        tls_col.metric(ui_text("TLS"), ui_text(scan_report["tls"]["status"]))
        reputation_col.metric(ui_text("Threat match"), ui_text("Listed") if scan_report["overall"] == "source_listed_match" else ui_text("None confirmed"))
        with st.expander(ui_text("Advanced scan evidence"), expanded=False):
            st.markdown(f"**{ui_text('DNS')}**")
            if scan_report["dns"].get("addresses"):
                st.write(", ".join(scan_report["dns"]["addresses"]))
            else:
                st.write(scan_report["dns"].get("detail") or scan_report["dns"].get("error") or ui_text(scan_report["dns"]["status"]))
            st.markdown(f"**{ui_text('Redirects (HEAD only)')}**")
            if scan_report["redirects"]["chain"]:
                for hop in scan_report["redirects"]["chain"]:
                    hop_state = hop.get('status_code', hop.get('status'))
                    st.write(f"{hop_state if isinstance(hop_state, int) else ui_text(hop_state)}: {hop['url']}")
            else:
                st.write(ui_text(scan_report["redirects"]["status"]))
            st.markdown(f"**{ui_text('TLS certificate')}**")
            st.write(scan_report["tls"].get("certificate") or ui_text(scan_report["tls"]["status"]))
            st.markdown(f"**{ui_text('Threat sources')}**")
            if scan_report["reputation"]["findings"]:
                for item in scan_report["reputation"]["findings"]:
                    source_status=item.get("status", "unknown").replace("_", " ").title()
                    st.write(f"{item.get('source', ui_text('Source'))}: {ui_text(source_status)} · {ui_text('retrieved')} {item.get('retrieved_at', ui_text('time unavailable'))}")
            else:
                st.write(ui_text(scan_report["reputation"]["status"]))
            st.markdown(f"**{ui_text('Domain registration')}**")
            st.write(scan_report["identity"]["findings"] or ui_text(scan_report["identity"]["status"]))
            if scan_report.get("lookalike_hint"):
                st.warning(ui_text(scan_report["lookalike_hint"]["assessment"]), title=ui_text("Name comparison is inconclusive"))
            for limitation in scan_report["limitations"]:
                st.caption(ui_text(limitation))
            st.caption(ui_text("Checked at {time} · Page content fetched: {content} · Scripts executed: {scripts}").format(
                time=scan_report['retrieved_at'], content=scan_report['safety']['page_content_fetched'],
                scripts=scan_report['safety']['javascript_executed']))
        with st.expander(ui_text("Related public guidance"), expanded=False):
            # A blocked URL (for example a private/reserved address) does not
            # need public pattern lookup, so this context is intentionally None.
            url_context = st.session_state.get("standalone_url_context") or {}
            if url_context.get("explanations"):
                for explanation in url_context["explanations"]:
                    st.write(ui_text(explanation))
            for article in url_context.get("articles", []):
                st.markdown(f"**[{article['title']}]({article['url']})** · {article['publisher']} · {article['date_label']}")
                st.caption(f"{article['classification']} · {article['headline_kind'].replace('_', ' ')} · {article['summary']}")
            if not url_context.get("articles"):
                    st.caption(ui_text(url_context.get("message", "No related public guidance is available.")))
        url_reporting = st.session_state.get("standalone_url_reporting", {})
        if url_reporting.get("area"):
            st.caption(ui_text("Postal lookup area: {area} · This is a location hint, not a police-jurisdiction determination.").format(area=url_reporting['area']))
        for route in url_reporting.get("routes", []):
            st.markdown(f"**{route['name']}** · [{ui_text('Open reporting page')}]({route['website']})")
            if route.get("contact"):
                st.write(f"{ui_text('Contact')}: {route['contact']}")
            st.caption(f"{ui_text(route['method'])} {ui_text('Source')}: [{route['source']}]({route['source_url']}).")
        for route in url_reporting.get("discovered", []):
            st.markdown(f"**{route['name']}** · [{ui_text('Open candidate page')}]({route['website']})")
            if route.get("contact"):
                st.caption(ui_text("Number in search-result snippet: {contact} · not independently verified; confirm on the linked agency page.").format(contact=route['contact']))
            st.caption(f"{ui_text(route['method'])} {ui_text('Candidate found dynamically; verify details on the linked page before use.')}")
        if url_reporting.get("message"):
            st.info(ui_text(url_reporting["message"]))
        if url_reporting.get("errors"):
            st.caption(ui_text("Local reporting lookup was incomplete; no contact details were inferred."))


with reporting_tab:
    st.markdown(f'<div class="eyebrow">{ui_text("GLOBAL DIRECTORY")}</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="section-heading">{ui_text("Official reporting contacts")}</div>', unsafe_allow_html=True)
    country_code = st.session_state.get("reporting_country", "IN")
    row = country_record(country_code)
    if row:
        st.markdown(f"### {row['country']} ({row['iso2']})")
        st.caption(ui_text("National contact information is shown without requiring a postal code. Verified sources and review dates are included."))
        national = row["national_cybercrime_agency"]
        if row["coverage_status"] == "verified_national_route":
            st.markdown(f"**{ui_text('National reporting agency')}**  \n{national['value']}")
            st.markdown(f"**{ui_text('Complaint/report website')}**  \n[{row['complaint_website']['value']}]({row['complaint_website']['value']})")
            helpline = row["cybercrime_fraud_helpline"]
            if helpline["value"]:
                st.markdown(f"**{ui_text('Cybercrime/fraud helpline')}**  \n{helpline['value']}")
            elif helpline["status"] == "not_published":
                st.markdown(f"**{ui_text('Helpline')}**  \n{ui_text('No helpline is published in the cited directory source.')}")
            else:
                st.markdown(f"**{ui_text('Helpline')}**  \n{ui_text('No verified national helpline is currently listed.')}")
            email = row["official_reporting_email"]
            if email["value"]:
                st.markdown(f"**{ui_text('Official reporting email')}**  \n[{email['value']}](mailto:{email['value']})")
            elif email["status"] == "not_published":
                st.markdown(f"**{ui_text('Official reporting email')}**  \n{ui_text('The official source says no email contact is published for this route.')}")
            else:
                st.markdown(f"**{ui_text('Official reporting email')}**  \n{ui_text('No verified national reporting email is currently listed.')}")
            if row.get("reporting_method"):
                st.write(ui_text(row["reporting_method"]))
            st.caption(f'{ui_text("Verified")} {row.get("verification_date") or ui_text("date unavailable")} · [{ui_text("Source")}]({national["source_url"]})')
            for extra in row.get("additional_routes", []):
                with st.container(border=True):
                    st.markdown(f"**{extra['name']}** · {extra.get('role', '')}")
                    if extra.get("contact"):
                        st.write(f"{ui_text('Contact')}: {extra['contact']}")
                    st.markdown(f"[{ui_text('Open official page')}]({extra['website']})")
                    source_url = extra.get('source_url') or extra['website']
                    st.caption(f'{ui_text("Verified")} {extra.get("verification_date") or ui_text("date unavailable")} · [{ui_text("Source")}]({source_url})')
        else:
            st.info(ui_text("No verified national cybercrime reporting contact is currently maintained for this country. This does not mean the country has no service; NULLYSIS will not guess an agency or contact."))
            for field_name, label in [("national_cybercrime_agency", "Agency"), ("cybercrime_fraud_helpline", "Helpline"),
                                      ("official_reporting_email", "Email"), ("complaint_website", "Complaint website")]:
                field = row[field_name]
                if field.get("value"):
                    st.write(f"{ui_text(label)}: {field['value']}")
                else:
                    st.caption(ui_text("{label}: not verified in the current directory").format(label=ui_text(label)))

    roster_rows = [country_record(item) for item in COUNTRY_CODES]
    verified_count = sum(1 for item in roster_rows if item["coverage_status"] == "verified_national_route")
    portal_count = sum(1 for item in roster_rows if item["coverage_status"] == "verified_national_route" and item["complaint_website"].get("value"))
    helpline_count = sum(1 for item in roster_rows if item["cybercrime_fraud_helpline"].get("value"))
    reporting_email_count = sum(1 for item in roster_rows if item["official_reporting_email"].get("value"))
    technical_country_count = sum(1 for item in roster_rows if item.get("technical_response_contacts"))
    st.divider()
    st.caption(ui_text("Coverage: {countries} ISO-listed country/area records · {routes} manually source-reviewed national complaint routes · {portals} verified complaint portals · {helplines} published helpline contacts · {emails} verified national reporting emails · {missing} records without a verified national route. FIRST lists technical response teams in {teams} countries; these are not citizen-reporting contacts. A field marked unverified does not mean no service exists. Roster source: [FIRST.org country API]({source}).").format(
        countries=len(COUNTRY_CODES), routes=verified_count, portals=portal_count,
        helplines=helpline_count, emails=reporting_email_count,
        missing=len(COUNTRY_CODES) - verified_count, teams=technical_country_count,
        source=FIRST_COUNTRIES_SOURCE))


# =========================================================
# GLOBAL INTELLIGENCE
# =========================================================

with intelligence_tab:

    st.markdown(
        f'<div class="eyebrow">{ui_text("WORLDWIDE CYBERSECURITY MONITOR")}</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        f'<div class="section-heading">{ui_text("Global Threat Intelligence")}</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<span class="live-dot"></span>'
        '<span style="color:#77796F;font-size:12px;">'
        f'{ui_text("Official source feeds · 15-minute cache")}'
        '</span>',
        unsafe_allow_html=True
    )

    st.write(
        ui_text("Published security advisories, vulnerabilities, phishing campaigns, malware and emerging digital threats.")
    )

    if st.button(ui_text("↻ Refresh intelligence")):

        fetch_rss_advisories.clear()
        fetch_certin.clear()
        fetch_recent_scam_coverage.clear()
        st.rerun()

    if intelligence_tab.open:
        with st.spinner(ui_text("Retrieving published advisories...")):
            rss_articles, source_errors, advisories_refreshed_at = fetch_rss_advisories()
            indian_articles = fetch_certin()
            scam_coverage = fetch_recent_scam_coverage()
    else:
        rss_articles, source_errors, advisories_refreshed_at, indian_articles = [], [], None, []
        scam_coverage = {"status": "not_loaded", "articles": [], "message": ui_text("Open Global Intelligence to retrieve recent public reports.")}

    all_articles = indian_articles + rss_articles

    # Deduplicate without inventing or altering headlines.
    seen = set()
    unique_articles = []

    for item in all_articles:

        key = item["link"].strip().lower()

        if key and key not in seen:
            seen.add(key)
            unique_articles.append(item)

    unique_articles.sort(
        key=lambda item: item["timestamp"],
        reverse=True
    )

    st.divider()

    metric1, metric2 = st.columns(2)

    with metric1:
        st.metric(ui_text("Advisories retrieved"), len(unique_articles))

    with metric2:
        working_sources = (len(RSS_SOURCES) - len(source_errors)) + int(bool(indian_articles)) + int(scam_coverage.get("status") == "available")
        st.metric(ui_text("Source groups available"), working_sources)

    if scam_coverage.get("retrieved_at"):
        st.caption(ui_text("Official feeds refreshed {feeds} · Pattern coverage refreshed {patterns}. Generic searches only; no submitted message text or identifiers are sent.").format(feeds=advisories_refreshed_at or ui_text("date unavailable"), patterns=scam_coverage['retrieved_at']))
    elif advisories_refreshed_at:
        st.caption(ui_text("Feeds last retrieved: {time}").format(time=advisories_refreshed_at))

    st.markdown(f'<div class="section-heading">{ui_text("Recent scam and incident coverage")}</div>', unsafe_allow_html=True)
    st.caption(ui_text("These are related public headlines, not verified links to the message being investigated. Article bodies are not fetched by this search."))
    if scam_coverage.get("articles"):
        for article in scam_coverage["articles"][:8]:
            with st.container(border=True):
                st.subheader(article["title"])
                st.caption(f"{article['publisher']} · {ui_text('Publisher country')}: {article.get('country', ui_text('Not identified'))} · {article.get('date_label', ui_text('Publication date not supplied'))}")
                st.write(article["summary"])
                st.link_button(ui_text("Open original article ↗"), article["url"])
    else:
        st.info(ui_text(scam_coverage.get("message", "No related public coverage is available right now.")))

    region_sources = ("All regions", "South Asia", "North America", "Europe", "Asia Pacific")
    selected_region_label = st.selectbox(
        ui_text("Filter by region"),
        [ui_text(source) for source in region_sources],
        key="intelligence_region",
    )
    selected_region = next(
        source for source in region_sources if ui_text(source) == selected_region_label
    )

    search_term = st.text_input(
        ui_text("Search advisories"),
        placeholder=ui_text("Search a threat, vulnerability or keyword..."),
        key="intelligence_search",
    )

    visible = unique_articles

    if selected_region != "All regions":

        visible = [
            item for item in visible
            if item["region"] == selected_region
        ]

    if search_term.strip():

        term = search_term.strip().lower()

        visible = [
            item for item in visible
            if term in item["title"].lower()
            or term in item["description"].lower()
        ]

    st.markdown(
        f'<div class="section-heading">{ui_text("Latest published advisories")}</div>',
        unsafe_allow_html=True
    )

    if not visible:

        st.warning(
            ui_text("No advisories are currently available for this filter. Try another region or check the official source websites.")
        )

    else:

        for item in visible[:25]:

            # Native Streamlit card: no raw HTML rendering.
            with st.container(border=True):

                st.caption(f"{item['source']}  ·  {ui_text(item['region'])}")

                st.subheader(item["title"])

                if item["description"]:

                    st.write(item["description"])

                else:

                    st.write(
                        ui_text("Open the original source for full advisory details.")
                    )

                st.caption(
                    f"{ui_text('Published')}: {item['date']}"
                )

                st.link_button(
                    ui_text("Read original advisory ↗"),
                    item["link"]
                )

    if source_errors:

        st.caption(
            ui_text("Some sources could not be reached during this refresh: ")
            + ", ".join(source_errors)
        )

    st.caption(
        ui_text("Advisories are retrieved from the named publishers. NULLYSIS does not independently verify reported incidents. Feed availability and coverage may vary.")
    )


# =========================================================
# LEARN & PROTECT
# =========================================================

with learn_tab:

    st.markdown(
        f'<div class="eyebrow">{ui_text("DIGITAL SAFETY KNOWLEDGE")}</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        f'<div class="section-heading">{ui_text("Learn. Recognise. Protect.")}</div>',
        unsafe_allow_html=True
    )

    st.write(ui_text("Short practical guides. Each guide links to official advice; reporting routes vary by country."))
    with st.expander(ui_text("Privacy and external lookups"), expanded=False):
        st.write(ui_text("Message text and model predictions are processed locally and are not saved in the analysis cache. Generic scam-pattern labels may be sent to GDELT for public article discovery; raw message text and extracted personal indicators are not sent. Extracted domains and claimed organisation names may be sent to RDAP/Wikidata, and a URL may be sent to URLhaus when configured. OpenPhish's public feed is downloaded and matched locally. Uploaded images remain in session memory and OCR runs locally. NULLYSIS does not download OCR models from the investigation screen. The selected country code may be sent to FIRST.org to check listed incident-response teams; no message or personal information is sent to that directory."))
    for guide in load_safety_guides():
        with st.expander(ui_text(guide["title"])):
            st.markdown(f"**{ui_text('How it works')}**")
            st.write(ui_text(guide["how_it_works"]))
            st.markdown(f"**{ui_text('Warning signs')}**")
            for sign in guide["warning_signs"]:
                st.markdown(f"- {ui_text(sign)}")
            st.markdown(f"**{ui_text('Prevent it')}**")
            st.write(ui_text(guide["prevent"]))
            st.markdown(f"**{ui_text('If this has already happened')}**")
            st.write(ui_text(guide["if_happened"]))
            st.markdown(f"**{ui_text('Official sources')}**")
            for source in guide["sources"]:
                st.markdown(f"- [{source['name']}]({source['url']})")


if feature_enabled("NULLYSIS_ENABLE_REVIEWER_CONSOLE", default=False):
    # Streamlit may put this script's directory on sys.path as ``app`` during
    # AppTest. Importing ``app.review_console`` can then resolve this executing
    # script again and duplicate globally keyed elements. Load the sibling module.
    from review_console import render as render_review_console
    render_review_console(st)
