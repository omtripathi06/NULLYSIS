"""Privacy-safe tests for the legacy evidence traceability helpers."""
import unittest

from src.intelligence.schemas import IntelligenceCase
from src.intelligence.evidence import add_evidence, add_finding, validate_evidence_links


class EvidenceTraceabilityTests(unittest.TestCase):
    def test_findings_link_only_to_existing_evidence(self):
        message = "Your account will be blocked today. Update your PAN."
        case = IntelligenceCase(original_text=message)
        phrase_a = "account will be blocked today"
        phrase_b = "Update your PAN"
        e1 = add_evidence(
            case, description="Message threatens account suspension",
            evidence_type="URGENCY_THREAT", observed_value=phrase_a,
            start_char=message.index(phrase_a), end_char=message.index(phrase_a) + len(phrase_a),
        )
        e2 = add_evidence(
            case, description="Message requests identity information",
            evidence_type="IDENTITY_INFORMATION_REQUEST", observed_value=phrase_b,
            start_char=message.index(phrase_b), end_char=message.index(phrase_b) + len(phrase_b),
        )
        finding = add_finding(
            case, category="PHISHING", label="POSSIBLE_KYC_PHISHING",
            description="Suspension pressure combined with an identity request.",
            evidence_ids=[e1.evidence_id, e2.evidence_id], confidence=0.85,
        )
        report = validate_evidence_links(case)
        self.assertTrue(report["valid"])
        self.assertEqual(report["finding_count"], 1)
        self.assertEqual(set(finding.evidence_ids), {e1.evidence_id, e2.evidence_id})


if __name__ == "__main__":
    unittest.main()
