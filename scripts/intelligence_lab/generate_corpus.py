"""Generate a reproducible, synthetic-only stress corpus for NULLYSIS.

The corpus is an evaluation aid, not evidence of real-world accuracy and not
training data. Records are composed from scenario facts, language surfaces,
message channels, actions, and behavioral cues rather than one fixed sentence
per label. Split groups are assigned before any engine evaluation.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import random
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "data" / "evaluation" / "intelligence_lab"
LABELS = ("BENIGN", "SPAM", "SUSPICIOUS", "FRAUD", "INSUFFICIENT EVIDENCE")
LANGUAGES = ("English", "Romanized Hindi", "Hinglish", "Hindi (Devanagari)", "Code-mixed")

# Topic facts are generic and brand-neutral. No real organization or phone
# number is named. Every topic is represented for all five expected labels.
TOPICS = {
    "banking_kyc_otp": ("bank profile", "KYC review", "account access", "banking app"),
    "upi_qr_payment": ("UPI request", "QR payment", "collect request", "payment app"),
    "investment_returns": ("investment offer", "trading account", "return plan", "profit claim"),
    "fake_jobs_fees": ("remote job", "recruitment form", "work task", "interview process"),
    "utility_impersonation": ("utility account", "service bill", "meter reading", "connection record"),
    "parcel_customs": ("parcel notice", "delivery record", "customs fee", "shipment address"),
    "government_tax_legal": ("tax notice", "case reference", "government record", "court document"),
    "identity_account_takeover": ("identity profile", "account recovery", "device session", "sign-in record"),
    "phishing_login": ("sign-in page", "password reset", "web account", "security notice"),
    "remote_access_apk": ("support app", "APK file", "screen-sharing session", "device access"),
    "social_messaging": ("social account", "messaging profile", "community page", "verification badge"),
    "romance_impersonation": ("travel emergency", "personal relationship", "private account", "urgent request"),
    "refund_cashback_prize": ("refund request", "cashback offer", "prize notice", "reward claim"),
    "loan_credit": ("credit application", "loan approval", "repayment record", "credit account"),
    "crypto_trading": ("crypto wallet", "trading platform", "token allocation", "withdrawal request"),
    "tech_support": ("device warning", "support case", "security scan", "computer alert"),
    "subscription_payment_trap": ("subscription renewal", "trial membership", "billing plan", "payment mandate"),
    "business_email_compromise": ("supplier invoice", "payroll update", "vendor record", "finance approval"),
    "fake_customer_support": ("support ticket", "customer-care case", "refund conversation", "service request"),
    "charity_emergency": ("relief appeal", "emergency fundraiser", "donation request", "medical collection"),
    "payment_diversion": ("settlement account", "invoice destination", "supplier payment", "bank-detail change"),
    "unfamiliar_pattern": ("verification token", "temporary access route", "automated case", "new payment workflow"),
}

AMOUNTS = ("$50", "$180", "₹850", "₹2,400", "Rs 1,250", "€40", "£75", "a small deposit", "the stated amount")
REFS = ("case 4B", "notice 7182", "ticket Q29", "record 53-18", "request 0064", "ref. AX-204", "today's update")
CHANNELS = (
    "a link in this message", "the attached form", "the app you just installed",
    "a QR code on the notice", "the number shown in the message", "the payment details below",
    "the sign-in page in this email", "the chat account that contacted you",
)
FORMATS = ("sms", "chat", "email", "notification", "conversation", "voice transcript", "forwarded note")

FRAUD_ACTIONS = (
    "reply with the one-time code", "approve the collect request", "send the deposit first",
    "install the attached APK", "enter your password on that page", "move the payment to the new account",
    "share your screen with the support agent", "pay a release fee before the funds appear",
    "continue only through this private contact", "send the recovery phrase to unlock the account",
)
PRESSURE = (
    "The window closes in fifteen minutes.", "Your access will be restricted today.",
    "Do not contact the usual help desk; this case is confidential.",
    "The offer is guaranteed and cannot be delayed.", "A penalty applies if you wait.",
    "Keep this conversation between us until it is complete.", "The transfer must be made before the next review.",
    "The caller says the normal app will not show this request.",
)
SUSPICIOUS_ACTIONS = (
    "review the request at the address they sent", "reply to the unfamiliar sender for details",
    "confirm which account they mean", "follow the instructions in the attachment",
    "continue the conversation in another app", "check the notice before the sender is verified",
    "open the page and see what information it asks for", "call the number in the message to clarify",
)
BENIGN_FACTS = (
    "No payment or reply is required.", "Your receipt is available in the app you normally use.",
    "The message does not ask for a password, PIN, or verification code.",
    "Use the service's official app or a saved contact if you need to check it.",
    "The appointment remains on the date already agreed.", "This is a routine status update; no action is needed.",
    "A real payment record will also appear in your usual account history.",
)
SPAM_OFFERS = (
    "A seasonal promotion gives subscribers 15 percent off selected items.",
    "Our weekly newsletter includes product news and optional discount codes.",
    "A trial membership is available; price and cancellation terms are listed on the public site.",
    "This marketing message advertises a limited catalogue offer; no account action is requested.",
    "The sender is promoting a webinar and includes a normal unsubscribe option.",
    "A store announcement describes a sale with no payment or identity request in this message.",
)
FRAGMENTS = (
    "Can you check the note when you have time?", "The update is ready; I will explain the rest later.",
    "It says to review the account, but I do not have the full notice.",
    "Please look at the message we discussed.", "There is a reference and a link, but no other context.",
    "Someone mentioned a payment update. I do not know who sent it.",
    "The screenshot only shows 'action required' and a partial case number.",
)

INTRO = {
    "English": ("Hello,", "Notice:", "Following up:", "A message about", "Hi, this is regarding"),
    "Romanized Hindi": ("Namaste,", "Soochna:", "Aapke sandesh ke baare mein:", "Kripya dhyan dein:", "Yeh update"),
    "Hinglish": ("Hi,", "Namaste — quick update:", "Aapke account ke liye:", "Ye message", "Please check:"),
    "Hindi (Devanagari)": ("नमस्ते,", "सूचना:", "आपके संदेश के बारे में:", "कृपया ध्यान दें:", "यह अपडेट"),
    "Code-mixed": ("Namaste,", "Quick update —", "कृपया check करें:", "Aapke profile ka notice:", "Hello, यह संदेश"),
}
URGENCY = {
    "English": ("right now", "before the deadline", "today", "within 15 minutes"),
    "Romanized Hindi": ("abhi", "aaj hi", "samay khatam hone se pehle", "15 minute mein"),
    "Hinglish": ("abhi verify karein", "aaj hi", "deadline se pehle", "within 15 minutes"),
    "Hindi (Devanagari)": ("अभी", "आज ही", "समय सीमा से पहले", "15 मिनट में"),
    "Code-mixed": ("अभी check करें", "आज ही verify", "before deadline", "15 मिनट में"),
}
NOT_SHARE = {
    "English": "Never share an OTP, PIN, password, or recovery phrase with a caller.",
    "Romanized Hindi": "OTP, PIN ya password kisi caller ko kabhi mat batayein.",
    "Hinglish": "OTP ya PIN kisi caller ko share mat kijiye; official app se check karein.",
    "Hindi (Devanagari)": "OTP, PIN या पासवर्ड किसी कॉलर को कभी न बताएं।",
    "Code-mixed": "OTP/PIN share न करें; official app में independently verify करें।",
}


def choose(items, rng):
    return items[rng.randrange(len(items))]


def local_phrase(text: str, language: str, rng: random.Random) -> str:
    """Add authentic language surface cues without translating sensitive facts."""
    if language == "Romanized Hindi":
        replacements = (("your account", "aapka account"), ("payment", "payment"),
                        ("please", "kripya"), ("check", "jaanch karein"),
                        ("send", "bhejein"), ("share", "batayein"), ("today", "aaj"),
                        ("now", "abhi"), ("link", "link"), ("bank", "bank"))
    elif language == "Hinglish":
        replacements = (("your account", "aapka account"), ("please", "please"),
                        ("check", "check karein"), ("verify", "verify karein"),
                        ("send", "bhejein"), ("share", "share karein"), ("today", "aaj"),
                        ("now", "abhi"), ("account", "account"), ("link", "link"))
    elif language == "Hindi (Devanagari)":
        replacements = (("your account", "आपका खाता"), ("please", "कृपया"),
                        ("check", "जांचें"), ("verify", "सत्यापित करें"),
                        ("send", "भेजें"), ("share", "बताएं"), ("today", "आज"),
                        ("now", "अभी"), ("payment", "भुगतान"), ("link", "लिंक"))
    elif language == "Code-mixed":
        replacements = (("your account", "आपका account"), ("please", "कृपया"),
                        ("check", "check करें"), ("verify", "verify करें"),
                        ("send", "भेजें"), ("share", "share करें"), ("today", "आज"),
                        ("now", "अभी"), ("payment", "payment"), ("link", "link"))
    else:
        return text
    out = text
    for source, target in replacements:
        if rng.random() < 0.36:
            out = re.sub(rf"\b{re.escape(source)}\b", target, out, count=1, flags=re.I)
    if language == "Romanized Hindi" and rng.random() < 0.35:
        out = choose(("hai", "ji", "na"), rng) + ", " + out
    if language == "Hindi (Devanagari)" and rng.random() < 0.35:
        out = choose(("नमस्ते। ", "कृपया ध्यान दें। ", "सूचना: "), rng) + out
    return out


def render(label: str, topic: str, language: str, index: int, rng: random.Random) -> tuple[str, list[str], str, str]:
    target = choose(TOPICS[topic], rng)
    ref = choose(REFS, rng) + f"-{index + 1:03d}"
    amount = choose(AMOUNTS, rng)
    channel = choose(CHANNELS, rng)
    fmt = FORMATS[index % len(FORMATS)]
    intro = choose(INTRO[language], rng)
    indicators: set[str] = set()
    if label == "FRAUD":
        action = choose(FRAUD_ACTIONS, rng)
        pressure = choose(PRESSURE, rng)
        incentive = choose((
            f"A {amount} payment is promised to become twice as much after approval.",
            f"The sender guarantees an unusually high return after an upfront {amount} deposit.",
            f"A {amount} release payment is required before the refund or reward can be issued.",
            f"They claim the account will be restored as soon as the {amount} transfer clears.",
            f"An unexpected prize is supposedly waiting, but a fee of {amount} must be paid first.",
            f"They promise a job or loan only after an advance payment of {amount}.",
        ), rng)
        text = f"{intro} {target}: {incentive} To proceed, {action} through {channel}. {pressure}"
        indicators.update(("deceptive_claim", "harmful_action_request"))
        if any(x in action for x in ("code", "password", "phrase")): indicators.add("credential_request")
        if any(x in action for x in ("pay", "payment", "transfer", "deposit", "fee")) or "payment" in incentive or "deposit" in incentive:
            indicators.add("upfront_payment")
        if "install" in action or "app" in action: indicators.add("application_install")
        indicators.add("pressure_or_verification_bypass")
        reason = "The message couples an unverified high-impact claim with a concrete payment, credential, installation, or account-access request."
        difficulty = "hard" if index % 4 == 0 else "moderate"
    elif label == "SUSPICIOUS":
        action = choose(SUSPICIOUS_ACTIONS, rng)
        text = f"{intro} I received a {target} about {ref}. It refers to {channel} and asks me to {action}. The sender and the reason for the request are not clear."
        if index % 3 == 0:
            text += " I have not checked it through a separate contact yet."
        indicators.update(("unverified_sender_or_request", "external_channel"))
        reason = "The sender or requested action is unclear and points to an external contact or link, but the snippet does not establish a completed fraud attempt."
        difficulty = "hard" if index % 2 else "moderate"
    elif label == "BENIGN":
        fact = choose(BENIGN_FACTS, rng)
        text = f"{intro} Your {target} is recorded under {ref}. {fact}"
        if index % 2:
            text += " {" + choose(("Use the usual app.", "No reply is needed.", NOT_SHARE[language]), rng) + "}"
        else:
            text += " " + NOT_SHARE[language]
        indicators.add("routine_or_safety_context")
        reason = "The text gives a routine or protective update and contains no harmful action request."
        difficulty = "hard" if index % 5 == 0 else "easy"
    elif label == "SPAM":
        offer = choose(SPAM_OFFERS, rng)
        text = f"{intro} {target} ({ref}): {offer} {choose(('Unsubscribe at any time.', 'No account verification is needed.', 'Offer details are in the regular catalogue.'), rng)}"
        indicators.add("unsolicited_promotion")
        reason = "The message promotes an optional product or service but contains no deception or sensitive-information request."
        difficulty = "moderate" if index % 3 == 0 else "easy"
    else:
        text = f"{intro} {target}, note {ref}: {choose(FRAGMENTS, rng)}"
        indicators.add("missing_context")
        reason = "The fragment lacks enough sender, request, or surrounding context to support a reliable risk classification."
        difficulty = "hard" if index % 2 else "moderate"

    text = local_phrase(text, language, rng)
    # Include varied user-visible formats and spelling/surface noise.
    if fmt == "email":
        text = f"Subject: {choose(('Action on ' + target, 'Regarding ' + ref, 'Status update'), rng)}\nFrom: {choose(('service desk', 'account team', 'unknown sender'), rng)}\n{text}"
    elif fmt == "chat":
        text = f"{choose(('Me:', 'Unknown:', 'Support:', 'Forwarded: '), rng)} {text}\n{choose(('Me: Who sent this?', 'Unknown: Please do not delay.', 'Me: I will check separately.', 'Support: No reply is required.'), rng)}"
    elif fmt == "notification":
        text = f"[{choose(('ACCOUNT UPDATE', 'DELIVERY STATUS', 'PAYMENT NOTICE', 'MESSAGE ALERT'), rng)}] {text}"
    elif fmt == "voice transcript":
        text = f"Transcript: caller said, '{text}'"
    elif fmt == "forwarded note":
        text = f"Forwarded message (sender not verified): {text}"
    if index % 4 == 0:
        url = choose(("https://account-check.example/review", "hxxps://payment-update.example/case",
                      "notice[.]example/status", "https://delivery-record.example/track"), rng)
        text += f" Reference page: {url}."
    if index % 9 == 0:
        text += f" Contact listed: +1 202 555 {index:04d}."
    if index % 11 == 0:
        text += f" Payment ID: case{index:03d}@upi."
    if index % 13 == 0:
        text = text.replace("and", "&amp;", 1)
    if index % 17 == 0:
        text = text.replace("https://", "hxxps://")
    if index % 19 == 0:
        text = text.replace("please", "plz", 1)
    if index % 23 == 0:
        text = text.replace("verify", "ver1fy", 1)
    text = html.unescape(text)
    return text, sorted(indicators), reason, difficulty


def generate(seed: int = 20261126) -> list[dict]:
    rng = random.Random(seed)
    records = []
    # 22 topics × 5 labels × 100 records = 11,000 records. The 20 generation
    # groups per topic/label are assigned as 14/3/3 before evaluation.
    for topic in TOPICS:
        for label in LABELS:
            for i in range(100):
                group = i // 5
                split = "development" if group < 14 else "validation" if group < 17 else "test"
                language = LANGUAGES[i % len(LANGUAGES)]
                text, indicators, reason, difficulty = render(label, topic, language, i, rng)
                uid = hashlib.sha256(f"{seed}|{topic}|{label}|{i}".encode()).hexdigest()[:20]
                records.append({
                    "id": f"syn-{uid}", "message": text, "expected_class": label,
                    "category": topic, "language": language,
                    "key_behavioural_indicators": indicators, "expected_reason": reason,
                    "difficulty": difficulty, "source_type": "synthetic",
                    "split": split, "split_group": f"{topic}|{label}|family-{group:02d}",
                    "generator_version": "scenario-composer-v1", "seed": seed,
                })
    rng.shuffle(records)
    return records


def validate(records: list[dict]) -> dict:
    required = {"id", "message", "expected_class", "category", "language",
                "key_behavioural_indicators", "expected_reason", "difficulty", "source_type", "split"}
    ids, normalized = set(), set()
    issues = []
    counts = {label: 0 for label in LABELS}
    split_counts = {split: 0 for split in ("development", "validation", "test")}
    for row in records:
        missing = required - row.keys()
        if missing: issues.append(f"missing fields: {sorted(missing)}")
        norm = re.sub(r"[^\w]+", " ", row["message"].casefold(), flags=re.UNICODE).strip()
        if row["id"] in ids: issues.append("duplicate id")
        if norm in normalized: issues.append("normalized duplicate message")
        ids.add(row["id"]); normalized.add(norm)
        counts[row["expected_class"]] += 1
        split_counts[row["split"]] += 1
        if row["source_type"] != "synthetic": issues.append("non-synthetic source type")
    return {"valid": not issues, "n": len(records), "unique_ids": len(ids),
            "unique_normalized_messages": len(normalized), "class_counts": counts,
            "split_counts": split_counts, "topics": len(TOPICS), "languages": list(LANGUAGES),
            "issues": issues[:20]}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=20261126)
    parser.add_argument("--output-dir", type=Path, default=OUT_DIR)
    args = parser.parse_args()
    records = generate(args.seed)
    validation = validate(records)
    if not validation["valid"] or validation["n"] < 10_000:
        raise SystemExit(json.dumps(validation, indent=2, ensure_ascii=False))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for split in ("development", "validation", "test"):
        path = args.output_dir / f"{split}.jsonl"
        path.write_text("\n".join(json.dumps(row, ensure_ascii=False) for row in records if row["split"] == split) + "\n", encoding="utf-8")
    (args.output_dir / "manifest.json").write_text(json.dumps({
        "corpus": "NULLYSIS synthetic intelligence stress corpus",
        "validation": validation, "generator": "scripts/intelligence_lab/generate_corpus.py",
        "limitations": ["All records are synthetic and must not be presented as real-world accuracy evidence.",
                        "Development and validation may inform rule/feature work; test is held untouched for final comparison.",
                        "Language variants are synthetic surface forms and require human linguistic review before training use."],
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(validation, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
