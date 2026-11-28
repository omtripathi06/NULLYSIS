"""Label-aware triage that keeps evidence, inference, and unknowns separate."""

TOPIC_VERDICTS = {
    "Legitimate / Benign": "BENIGN",
    "General Spam / Telemarketing": "SPAM",
}
TOPIC_FRAUD = {
    "Bank Account Freeze", "Courier Scam", "Electricity Disconnection", "Fake KYC",
    "Loan Scam", "Lottery / Prize", "OTP / Credential Theft", "Telegram Job",
    "Traffic e-Challan", "UPI Fraud",
}
# This is a conservative decision boundary on the existing model's raw
# one-vs-rest scores, not a probability. Evaluation records its source basis.
TOPIC_GAP_MIN = 0.50


def decide(l1, l2, l3, l4_findings, l5_findings, model_predictions=None):
    model_predictions = model_predictions or {}
    intents = {x["intent"] for x in l3.get("intents", [])}
    tactics = {x["tactic"] for x in l3.get("tactics", [])}
    model_summary = []
    for key, meaning in {
        "bsis_scam": "BSIS source-specific pattern label; not fraud-specific",
        "scamshield_broad": "ScamShield positive includes scams and spam/telemarketing",
        "global_spam": "Global SpamShield spam versus normal; not fraud-specific",
        "scamshield_intent": "ScamShield source topic category; not independently verified",
    }.items():
        result = model_predictions.get(key)
        if result is None:
            continue
        model_summary.append({"head": key, "prediction": result.get("prediction"),
                              "meaning": meaning, "raw_margin": result.get("margin"),
                              "score_type": result.get("score_type"), "probability": None})

    listed = [item for item in l5_findings if item.get("status") == "listed"]
    unavailable = [{"source": item.get("source"),
                    "reason": item.get("reason") or item.get("error") or item.get("status")}
                   for item in l5_findings if item.get("status") in {"unavailable", "error", "not_run"}]
    observed = [{"signal": name, "evidence_spans": [span for intent in l3.get("intents", [])
                 if intent["intent"] == name for span in intent.get("evidence_spans", [])],
                 "epistemic_status": "message_text_observation"}
                for name in sorted(intents)]
    signals = sorted(intents)
    inferences = []

    # More specific, observable evidence takes precedence over source-specific
    # topic labels. Exact feed hits are reported separately from model outputs.
    strong_credential = bool(intents & {"share_otp_pin", "credential_harvest"})
    coercive = bool(tactics & {"urgency", "fear", "authority"})
    # Restrict rule-only fraud overrides to explicit credential disclosure
    # under pressure. Payment/app requests are still reported as risky intent;
    # without corroboration they cannot overturn a clear topic classification.
    strong_rule_fraud = strong_credential and coercive

    topic = model_predictions.get("scamshield_intent") or {}
    topic_label = str(topic.get("prediction", ""))
    topic_gap = topic.get("margin")
    topic_clear = isinstance(topic_gap, (int, float)) and topic_gap >= TOPIC_GAP_MIN
    topic_verdict = None
    if topic_clear:
        if topic_label in TOPIC_VERDICTS:
            topic_verdict = TOPIC_VERDICTS[topic_label]
        elif topic_label in TOPIC_FRAUD:
            topic_verdict = "FRAUD"

    # High-impact user action requests are direct message evidence. A source
    # classifier's benign/spam topic must not erase a credential, OTP, KYC,
    # APK-install, or advance-fee request. Keep the result at SUSPICIOUS unless
    # stronger independent evidence supports FRAUD; this is not authentication.
    material_action_intents = sorted(intents & {
        "share_otp_pin", "credential_harvest", "verify_kyc", "install_app", "advance_fee",
    })
    model_conflicts = []
    if material_action_intents and topic_label in {"Legitimate / Benign", "General Spam / Telemarketing"}:
        model_conflicts.append({
            "model": "scamshield_intent",
            "model_prediction": topic_label,
            "message_evidence": material_action_intents,
            "resolution": "high-impact observed action takes precedence; verdict is capped at SUSPICIOUS without corroborating fraud evidence",
            "score_is_probability": False,
        })

    if listed:
        verdict, severity = "FRAUD", "high"
        signals.append("exact_threat_feed_match")
        observed.extend({"signal": "exact_threat_feed_match", "source": x.get("source"),
                         "indicator": x.get("indicator"), "epistemic_status": "verified_feed_match"}
                        for x in listed)
    elif strong_rule_fraud:
        verdict, severity = "FRAUD", "high"
        inferences.append({"signal": "coercive_or_deceptive_action_pattern",
                           "basis": sorted(intents & {"share_otp_pin", "credential_harvest", "transfer_money", "advance_fee", "install_app"}),
                           "caveat": "Text pattern indicates a potentially harmful request; sender identity and actual intent are unverified."})
    elif any(item.get("signal") == "money_request_with_extraordinary_return_claim"
             for item in l3.get("behaviour_signals", [])):
        verdict, severity = "SUSPICIOUS", "elevated"
        inferences.append({"signal": "money_request_with_extraordinary_return_claim",
                           "caveat": "A request for money coupled with an exceptional return promise warrants verification; the text alone does not prove fraud."})
    elif l3.get("safe_context") and not intents:
        verdict, severity = "BENIGN", "low"
        inferences.append({"signal": "explicitly_routine_or_safety_notice_context", "basis": l3["safe_context"],
                           "caveat": "This describes the supplied text only and does not authenticate its sender or links."})
    elif l3.get("promotional_content") and not intents and not coercive:
        verdict, severity = "SPAM", "low"
        inferences.append({"signal": "explicit_promotional_message_markers",
                           "caveat": "Promotional wording suggests unsolicited marketing; it does not establish fraud."})
    elif topic_verdict and not (material_action_intents and topic_verdict in {"BENIGN", "SPAM"}):
        verdict = topic_verdict
        severity = {"BENIGN": "low", "SPAM": "low", "FRAUD": "high"}[verdict]
        inferences.append({"signal": "source_topic_with_clear_decision_gap", "topic": topic_label,
                           "decision_gap": topic_gap,
                           "caveat": "Source-specific model inference; not a verified incident or calibrated probability."})
    elif intents or l3.get("behaviour_signals") or tactics & {"urgency", "fear", "reward"}:
        verdict, severity = "SUSPICIOUS", "elevated"
        inferences.append({"signal": "unresolved_action_or_pressure_pattern",
                           "caveat": "Evidence warrants independent verification but does not establish fraud."})
    else:
        verdict, severity = "INSUFFICIENT EVIDENCE", "unknown"

    unavailable.extend({"source": "L4 identity lookup", "reason": x.get("status") or x.get("reason")}
                       for x in l4_findings if x.get("status") in {"unavailable", "error", "not_run"})
    coverage = 3 + int(any(x.get("status") not in {"unavailable", "not_run", "not_applicable"} for x in l4_findings)) + int(any(x.get("status") in {"listed", "not_listed"} for x in l5_findings))
    return {
        "verdict": verdict, "severity": severity, "policy_score": None,
        "score_is_probability": False, "summary": {
            "BENIGN": "No harmful request was established in the supplied text; this does not authenticate the sender.",
            "SPAM": "The text resembles unsolicited or promotional messaging; this is distinct from a fraud finding.",
            "SUSPICIOUS": "Concerning language or actions need independent verification; fraud is not established.",
            "FRAUD": "A source scam-pattern classification, verified threat-feed match or strongly coercive harmful-action pattern was detected. Sender identity is not established.",
            "INSUFFICIENT EVIDENCE": "Available evidence is not enough to classify this message reliably.",
        }[verdict],
        "objective": l3.get("objective"), "signals": sorted(set(signals)),
        "observed_evidence": observed, "inferences": inferences,
        "model_signals": model_summary, "conflicting_evidence": bool(model_conflicts),
        "model_conflicts": model_conflicts,
        "uncertainty": {"abstain_from_safe_claim": verdict == "INSUFFICIENT EVIDENCE",
                        "feed_coverage": "partial_or_unavailable" if unavailable else ("not_applicable" if not l2.get("urls") else "queried"),
                        "unavailable_sources": unavailable},
        "evidence_coverage_layers": coverage,
        "limitations": ["Model margins and source topic labels are not calibrated probabilities.",
                        "A missing threat-feed match does not establish safety.",
                        "Verdicts describe the supplied text and available evidence, not verified sender identity."],
    }
