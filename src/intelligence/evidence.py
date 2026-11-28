"""Evidence management and traceability for NULLYSIS."""

from .schemas import Evidence, Finding, IntelligenceCase


def add_evidence(
    case: IntelligenceCase,
    description: str,
    evidence_type: str,
    observed_value: str | None = None,
    source: str = "submitted_message",
    verification_status: str = "EXTRACTED",
    start_char: int | None = None,
    end_char: int | None = None,
    reference: str | None = None,
) -> Evidence:
    """Add a traceable evidence record to an investigation."""

    if start_char is not None and start_char < 0:
        raise ValueError("start_char cannot be negative")

    if end_char is not None:
        if start_char is None or end_char < start_char:
            raise ValueError("Invalid evidence text positions")

    evidence = Evidence(
        description=description,
        evidence_type=evidence_type,
        observed_value=observed_value,
        source=source,
        verification_status=verification_status,
        start_char=start_char,
        end_char=end_char,
        reference=reference,
    )

    case.evidence.append(evidence)
    return evidence


def add_finding(
    case: IntelligenceCase,
    category: str,
    label: str,
    description: str,
    evidence_ids: list[str],
    confidence: float | None = None,
    status: str = "INFERRED",
) -> Finding:
    """Add an analytical finding linked to existing evidence."""

    if confidence is not None and not 0.0 <= confidence <= 1.0:
        raise ValueError("Confidence must be between 0 and 1")

    existing_ids = {item.evidence_id for item in case.evidence}

    missing_ids = set(evidence_ids) - existing_ids
    if missing_ids:
        raise ValueError(f"Unknown evidence IDs: {sorted(missing_ids)}")

    finding = Finding(
        category=category,
        label=label,
        description=description,
        evidence_ids=list(dict.fromkeys(evidence_ids)),
        confidence=confidence,
        status=status,
    )

    case.findings.append(finding)
    return finding


def validate_evidence_links(case: IntelligenceCase) -> dict:
    """Check evidence references and report traceability issues."""

    evidence_ids = [item.evidence_id for item in case.evidence]
    known_ids = set(evidence_ids)

    duplicate_ids = len(evidence_ids) != len(known_ids)
    issues = []

    if duplicate_ids:
        issues.append("Duplicate evidence IDs found")

    for index, finding in enumerate(case.findings):
        if not finding.evidence_ids:
            issues.append(f"Finding {index} has no supporting evidence")

        for evidence_id in finding.evidence_ids:
            if evidence_id not in known_ids:
                issues.append(
                    f"Finding {index} references missing evidence: {evidence_id}"
                )

    return {
        "valid": len(issues) == 0,
        "evidence_count": len(case.evidence),
        "finding_count": len(case.findings),
        "issues": issues,
    }
