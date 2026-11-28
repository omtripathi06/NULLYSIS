"""Shared data contracts for the NULLYSIS intelligence engine."""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import uuid4


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Evidence:
    description: str
    evidence_type: str
    evidence_id: str = field(default_factory=lambda: str(uuid4()))
    source: str = "submitted_message"
    verification_status: str = "UNVERIFIED"
    observed_value: Optional[str] = None
    start_char: Optional[int] = None
    end_char: Optional[int] = None
    source_date: Optional[str] = None
    reference: Optional[str] = None


@dataclass
class Entity:
    entity_type: str
    value: str
    normalized_value: Optional[str] = None
    claimed_role: Optional[str] = None
    verification_status: str = "UNVERIFIED"
    evidence_ids: list[str] = field(default_factory=list)


@dataclass
class Finding:
    category: str
    label: str
    description: str
    confidence: Optional[float] = None
    evidence_ids: list[str] = field(default_factory=list)
    status: str = "INFERRED"


@dataclass
class LayerResult:
    layer_id: str
    status: str = "not_run"
    findings: list[Finding] = field(default_factory=list)
    entities: list[Entity] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class IntelligenceCase:
    case_id: str = field(default_factory=lambda: str(uuid4()))
    created_at: str = field(default_factory=utc_now)
    input_type: str = "text"
    original_text: Optional[str] = None
    normalized_text: Optional[str] = None
    detected_language: Optional[str] = None
    user_action: str = "received"
    entities: list[Entity] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    layer_results: list[LayerResult] = field(default_factory=list)
    verdict: str = "UNASSESSED"
    overall_confidence: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
