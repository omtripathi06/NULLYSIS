"""Contextual, evidence-preserving intent signals for English/Hindi/Hinglish.

Rules in this module describe message text. They are not proof of attribution or
criminal conduct. Token normalization keeps offsets so every explanation quotes
the exact original characters rather than a transliterated/rewritten string.
"""
import re

# Python's Unicode ``\w`` omits many Indic combining vowel marks. Include
# the Indic block in token continuation so native-script aliases remain whole.
INDIC_WORD = r"[\w\u0900-\u0963\u0966-\u0DFF]"
TOKEN_RE = re.compile(INDIC_WORD + r"+(?:['’]" + INDIC_WORD + r"+)?|[^\w\s]", re.UNICODE)

# Small transliteration/translation bridge for common Indian SMS phrasing.
# This is a language lexicon, not a brand or sender list.
ALIASES = {
    # Romanized Hindi / Hinglish
    "aapka": "your", "aapki": "your", "aapke": "your", "apka": "your", "apki": "your",
    "khata": "account", "khaata": "account", "band": "blocked", "bandh": "blocked",
    "jaega": "will", "jaayega": "will", "jayega": "will", "jaegi": "will", "jayegi": "will",
    "hoga": "will", "hogi": "will", "bhejo": "send", "bhej": "send", "bhejna": "send",
    "bhejein": "send", "bhejiye": "send", "bheje": "send", "bhejden": "send",
    "karo": "do", "kijiye": "do", "kripya": "please", "krpya": "please",
    "abhi": "immediately", "turant": "immediately", "aaj": "today", "jaldi": "immediately",
    "paise": "money", "paisa": "money", "rupaye": "money", "jama": "deposit",
    "wapas": "return", "waapas": "return",
    "mat": "not", "nahi": "not", "nahin": "not", "na": "not", "kabhi": "ever",
    "khulega": "open", "kholo": "open", "kholiye": "open", "linkpe": "link",
    "paisa": "money", "nikalo": "withdraw", "nikalne": "withdraw",
    # Common native Hindi words, including frequent transliterations in SMS.
    "आपका": "your", "आपकी": "your", "आपके": "your", "खाता": "account", "अकाउंट": "account",
    "बंद": "blocked", "ब्लॉक": "blocked", "होगा": "will", "होगी": "will", "जाएगा": "will",
    "जायेगा": "will", "जाएगी": "will", "जायेगी": "will", "भेजो": "send", "भेजें": "send",
    "भेजिए": "send", "भेजें": "send", "अभी": "immediately", "तुरंत": "immediately", "आज": "today",
    "पैसे": "money", "रुपये": "money", "जमा": "deposit", "निकालें": "withdraw",
    "मत": "not", "नहीं": "not", "नहि": "not", "कभी": "ever", "कृपया": "please",
    "ओटीपी": "otp", "ओटिपी": "otp", "पिन": "pin", "पासवर्ड": "password", "केवाईसी": "kyc",
    "सत्यापित": "verify", "सत्यापन": "verify", "अपडेट": "update", "बिजली": "electricity",
    "बिल": "bill", "भुगतान": "payment", "शुल्क": "fee", "इनाम": "prize", "जीता": "won",
    "नौकरी": "job", "कमाएं": "earn", "कमाई": "earning", "लिंक": "link", "खोलें": "open",
    "क्लिक": "click", "डाउनलोड": "download", "इंस्टॉल": "install", "ऐप": "app",
    "कॉल": "call", "सरकार": "government", "पुलिस": "police", "बैंक": "bank",
    "कटेगा": "disconnect", "कटेगी": "disconnect", "कट": "disconnect", "कनेक्शन": "connection",
    "दोगुना": "double", "दोगुनी": "double", "दोगुने": "double", "वापस": "return",
    "लौटाऊंगा": "return", "लौटाऊंगी": "return", "लौटाऊँगा": "return", "लौटाऊँगी": "return",
}

INTENT_PATTERNS = {
    "share_otp_pin": [
        r"\b(?:share|send|tell|provide|forward|reply with|enter|reveal)\b.{0,35}\b(?:otp|pin|password|cvv|one[- ]time password|verification code|security code)\b",
        r"\b(?:otp|pin|password|cvv|one[- ]time password|verification code|security code)\b.{0,35}\b(?:share|send|tell|provide|forward|enter|reveal)\b",
    ],
    "credential_harvest": [
        r"\b(?:enter|submit|share|send|provide|confirm|update|verify)\b.{0,35}\b(?:login|password|user id|credentials|bank details|card details)\b",
        r"\b(?:login|password|user id|credentials|bank details|card details)\b.{0,35}\b(?:enter|submit|share|send|provide|confirm|update|verify)\b",
    ],
    "transfer_money": [
        r"\b(?:pay|transfer|send|deposit|recharge|top[- ]?up)\b.{0,35}\b(?:money|amount|rupees|payment|upi|₹|rs\.?|fee|deposit|account|wallet|fine|penalty)\b",
        r"\b(?:give|send|pay|transfer|deposit|lend|invest)\b.{0,24}(?:[$€£₹]\s*\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s*(?:dollars?|euros?|pounds?|rupees?|inr|rs\.?))",
        r"(?:[$€£₹]\s*\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s*(?:dollars?|euros?|pounds?|rupees?|inr|rs\.?)).{0,18}\b(?:give|send|pay|transfer|deposit|lend|invest)\b",
        r"\b(?:approve|accept)\b.{0,30}\b(?:payment|collect request|upi request|transaction)\b",
        r"\bcollect request\b|\bscan (?:the )?(?:qr|code)\b.{0,25}\b(?:pay|receive|refund|money)\b",
    ],
    "click_link": [r"\b(?:click|tap|open|visit)\b.{0,30}\b(?:link|url|below|here|website|page)\b"],
    "install_app": [
        r"\b(?:install|download)\b.{0,35}\b(?:apk|app|application|software|remote access|screen sharing|support tool)\b",
        r"\b(?:remote access|screen sharing)\b.{0,25}\b(?:app|application|tool|software)\b",
    ],
    "verify_kyc": [
        r"\b(?:kyc|account|card|sim)\b.{0,35}\b(?:verify|update|suspend|block|expire|reactivate|submit|confirm)\b",
        r"\b(?:verify|update|submit|confirm|reactivate)\b.{0,35}\b(?:kyc|account|card|sim|identity)\b",
    ],
    "advance_fee": [
        r"\b(?:processing|release|customs|advance|registration|joining|security deposit|withdrawal) fee\b",
        r"\bpay\b.{0,28}\b(?:fee|deposit|unlock|release|withdraw|activate|registration)\b",
        r"\b(?:deposit|recharge|top[- ]?up)\b.{0,28}\b(?:account|money|earnings|tasks?|wallet)\b",
    ],
    "call_number": [r"\b(?:call|contact|whatsapp)\b.{0,25}\b(?:number|us|support|executive|officer)\b"],
}

TACTIC_PATTERNS = {
    "urgency": r"\b(?:immediately|urgent|within \d+ (?:minutes?|hours?)|today|expire|last warning|final notice|now)\b",
    "fear": r"\b(?:blocked|suspended|deactivated|disconnected|legal action|arrest|penalty|warrant)\b",
    "authority": r"\b(?:rbi|police|government|bank|tax department|court|customs|electricity department|telecom department)\b",
    "reward": r"\b(?:prize|won|winner|reward|cashback|lottery|refund|gift)\b",
    "scarcity": r"\b(?:limited|last chance|only \d+|offer ends)\b",
}

FRAUD_OBJECTIVES = {
    "share_otp_pin": "Disclose an OTP, PIN, password or verification code",
    "credential_harvest": "Enter or disclose login, identity or payment details",
    "verify_kyc": "Verify or update an account or identity record",
    "transfer_money": "Send money or approve a payment request",
    "advance_fee": "Pay an upfront fee or deposit to unlock a promised service, job or funds",
    "click_link": "Open a supplied link or web page",
    "install_app": "Install an app, APK or remote-access tool",
    "call_number": "Contact a supplied number or supposed support agent",
}


def normalize_with_offsets(text):
    """Return canonical tokens plus a per-character map back to original text."""
    original = text or ""
    pieces, offsets = [], []
    for match in TOKEN_RE.finditer(original):
        token = match.group(0)
        canonical = ALIASES.get(token.casefold(), token.casefold())
        if pieces:
            pieces.append(" ")
            offsets.append(None)
        pieces.append(canonical)
        offsets.extend([(match.start(), match.end())] * len(canonical))
    return "".join(pieces), offsets


def _original_span(text, offsets, start, end):
    mapped = [pair for pair in offsets[start:end] if pair is not None]
    if not mapped:
        return None
    left = min(pair[0] for pair in mapped)
    right = max(pair[1] for pair in mapped)
    return {"start": left, "end": right, "text": text[left:right]}


def _is_negated(normalized, start):
    # Check the local clause on both sides. Hinglish often places the object
    # before the negative imperative ("OTP share mat karo").
    prefix = normalized[max(0, start - 48):start]
    suffix = normalized[start:start + 64]
    before = bool(re.search(r"\b(?:do not|don't|dont|never|not|avoid|stop|mat|nahi|nahin)\b(?:\s+\w+){0,3}\s*$", prefix))
    after = bool(re.match(r"\s+(?:not|never|mat|nahi|nahin)\b", suffix))
    object_first = bool(re.search(r"\b(?:otp|pin|password|cvv|verification code|security code)\b.{0,24}\b(?:share|send|tell|provide|forward|enter|reveal)\b\s+(?:not|never|mat|nahi|nahin)\b", normalized[max(0, start - 12):start + 64]))
    return before or after or object_first


def _safe_context(text, normalized, intents):
    warns_about_code = re.search(r"\b(?:otp|one[- ]time password|verification code|security code)\b.{0,55}\b(?:do not|don't|never|not|mat|nahi|nahin)\b.{0,25}\b(?:share|send|provide|tell|enter|disclose)\b", normalized)
    warns_about_action = re.search(r"\b(?:do not|don't|dont|never|mat|nahi|nahin)\b.{0,25}\b(?:share|send|provide|tell|enter|disclose)\b.{0,25}\b(?:otp|one[- ]time password|verification code|security code)\b", normalized)
    warns_hinglish_order = re.search(r"\b(?:otp|one[- ]time password|verification code|security code)\b.{0,20}\b(?:share|send|provide|tell|enter)\b\s+(?:not|never|mat|nahi|nahin)\b", normalized)
    if not intents and (warns_about_code or warns_about_action or warns_hinglish_order):
        return "An OTP or verification-code notice explicitly warns the recipient not to disclose it."
    if not intents and re.search(r"\b(?:parcel|package|shipment)\b.{0,60}\b(?:shipped|dispatched|out for delivery|expected delivery|delivered)\b", normalized):
        return "A routine delivery update is described without a payment or credential request."
    if not intents and re.search(r"\b(?:electricity bill|bill amount|bill is due)\b.{0,60}\b(?:due|due date|credited|paid|reminder)\b", normalized) and not re.search(r"\b(?:disconnect|pay now|click|link|otp|verify|fee)\b", normalized):
        return "A routine bill reminder is described without a threat, unusual payment instruction or credential request."
    if not intents and re.search(r"\b(?:account|a/c)\b.{0,35}\b(?:credited|debited|transaction alert|statement)\b", normalized) and not re.search(r"\b(?:click|share|send|verify|pay|call|urgent|blocked)\b", normalized):
        return "A routine transaction notification is described without an action request."
    return None


def analyse(text, model_predictions=None):
    original = text or ""
    normalized, offsets = normalize_with_offsets(original)
    intents = []
    evidence_spans = []
    for name, patterns in INTENT_PATTERNS.items():
        found = []
        for pattern in patterns:
            local_pattern = re.sub(r"\.\{(\d+,?\d*)\}", r"[^.!?।\n]{\1}", pattern)
            for match in re.finditer(local_pattern, normalized, flags=re.IGNORECASE):
                if _is_negated(normalized, match.start()):
                    continue
                span = _original_span(original, offsets, match.start(), match.end())
                if span and span["text"] not in [x["text"] for x in found]:
                    found.append(span)
        if found:
            intents.append({"intent": name, "matched_spans": [x["text"] for x in found], "evidence_spans": found})
            evidence_spans.extend({"type": "intent", **item} for item in found)

    tactics = []
    for name, pattern in TACTIC_PATTERNS.items():
        found = []
        local_pattern = re.sub(r"\.\{(\d+,?\d*)\}", r"[^.!?।\n]{\1}", pattern)
        for match in re.finditer(local_pattern, normalized, flags=re.IGNORECASE):
            if _is_negated(normalized, match.start()):
                continue
            span = _original_span(original, offsets, match.start(), match.end())
            if span and span["text"] not in [x["text"] for x in found]:
                found.append(span)
        if found:
            tactics.append({"tactic": name, "matched_spans": [x["text"] for x in found], "evidence_spans": found})
            evidence_spans.extend({"type": "tactic", **item} for item in found)

    intent_names = {item["intent"] for item in intents}
    tactic_names = {item["tactic"] for item in tactics}
    attack_stage = "lure_or_contact"
    if intent_names & {"share_otp_pin", "credential_harvest", "verify_kyc"}:
        attack_stage = "credential_or_identity_collection"
    if intent_names & {"transfer_money", "advance_fee"}:
        attack_stage = "payment_diversion_or_advance_fee"
    if "install_app" in intent_names:
        attack_stage = "potential_device_compromise"

    behavior_signals = []
    upfront = re.search(r"\b(?:registration|joining|processing|security deposit|withdrawal|release|customs) fee\b|\bpay\b.{0,28}\b(?:fee|deposit|unlock|release|withdraw|activate)\b", normalized)
    if upfront and not _is_negated(normalized, upfront.start()):
        span = _original_span(original, offsets, upfront.start(), upfront.end())
        if span:
            behavior_signals.append({"signal": "upfront_fee_or_release_condition", "evidence": [span["text"]], "evidence_spans": [span]})
            evidence_spans.append({"type": "behaviour_signal", **span})

    activity = re.search(r"\b(?:play|game|watch|like|rate|review|click|follow|subscribe|task|survey)\w*\b", normalized)
    earning = re.search(r"\b(?:earn|earning|income|paid|payment|receive|get|profit|salary)\w*\b", normalized)
    amount = re.search(r"(?:₹|rs\.?|inr)\s*\d[\d,]*(?:\.\d+)?\s*(?:k|lakh|lakhs)?|\b\d+(?:\.\d+)?\s*k\b", normalized)
    frequency = re.search(r"\b(?:per day|daily|every day|per hour|hourly|weekly)\b", normalized)
    if activity and earning and amount and frequency:
        spans = [_original_span(original, offsets, m.start(), m.end()) for m in (activity, earning, amount, frequency)]
        spans = [x for x in spans if x]
        behavior_signals.append({"signal": "specific_recurring_earnings_for_simple_tasks", "evidence": [x["text"] for x in spans], "evidence_spans": spans})
        evidence_spans.extend({"type": "behaviour_signal", **span} for span in spans)

    # A request for money paired with an extraordinary return promise is a
    # coherent scam-pattern indicator. Keep the three pieces of evidence
    # separately quotable and classify it as suspicious, not proof of fraud.
    amount_ask = re.search(
        r"(?:\b(?:give|send|pay|transfer|deposit|lend|invest)\b.{0,24}(?:[$€£₹]\s*\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s*(?:dollars?|euros?|pounds?|rupees?|inr|rs\.?))|(?:[$€£₹]\s*\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s*(?:dollars?|euros?|pounds?|rupees?|inr|rs\.?)).{0,18}\b(?:give|send|pay|transfer|deposit|lend|invest)\b)",
        normalized,
    )
    return_claim = re.search(
        r"\b(?:double|twice|2\s*x|twofold|guaranteed (?:return|profit)|(?:return|profit)\s+(?:of|will be|is)\s+\d+\s*(?:%|percent)|(?:i|we|they)\s+will\s+(?:return|repay|pay back))\b",
        normalized,
    )
    if amount_ask and return_claim and not _is_negated(normalized, amount_ask.start()):
        spans = [_original_span(original, offsets, match.start(), match.end())
                 for match in (amount_ask, return_claim)]
        spans = [span for span in spans if span]
        behavior_signals.append({
            "signal": "money_request_with_extraordinary_return_claim",
            "evidence": [span["text"] for span in spans],
            "evidence_spans": spans,
            "epistemic_status": "message_pattern_inference",
        })
        evidence_spans.extend({"type": "behaviour_signal", **span} for span in spans)

    promotional = bool(re.search(r"\b(?:discount|\d+\s*(?:%|percent)\s*off|buy one get one|bogo|sale|special offer|shop now|newsletter|promotional offer|unsubscribe|reply stop)\b", normalized))
    safe_context = _safe_context(original, normalized, intent_names)
    objectives = [FRAUD_OBJECTIVES[name] for name in FRAUD_OBJECTIVES if name in intent_names]
    if objectives:
        objective = objectives[0] if len(objectives) == 1 else " ".join(objectives[:2])
    else:
        objective = None

    model_predictions = model_predictions or {}
    topic = model_predictions.get("scamshield_intent")
    model_signal = None
    if topic:
        model_signal = {
            "task": "ScamShield source category",
            "label": str(topic.get("prediction")),
            "decision_gap": topic.get("margin"),
            "probability": None,
            "source": "existing_unified_model",
            "meaning": "Source-specific topic classification; not a verified finding.",
        }

    return {
        "intents": intents,
        "tactics": tactics,
        "attack_stage": attack_stage,
        "model_signal": model_signal,
        "behaviour_signals": behavior_signals,
        "evidence_spans": evidence_spans,
        "safe_context": safe_context,
        "promotional_content": promotional,
        "objective": objective,
        "method": "contextual rules with English, Romanized Hindi/Hinglish and Devanagari normalization; original spans preserved",
        "warning": "Rule matches and model categories are indicators, not proof of sender identity or criminal conduct.",
    }
