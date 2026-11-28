from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime, timezone

def utc_now():
    return datetime.now(timezone.utc).isoformat()

class Status(str, Enum):
    OK = "ok"
    NOT_FOUND = "not_found"
    UNAVAILABLE = "unavailable"
    ABSTAINED = "abstained"
    PARTIAL = "partial"

class Evidence(BaseModel):
    model_config = ConfigDict(extra="allow")
    layer: str
    claim: str
    value: Any = None
    source: str
    method: str
    status: Status = Status.OK
    retrieved_at: str = Field(default_factory=utc_now)
    confidence: Optional[float] = None
    details: dict = Field(default_factory=dict)

class LayerResult(BaseModel):
    layer: str
    status: Status = Status.OK
    summary: str = ""
    findings: list[dict] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

class AnalysisReport(BaseModel):
    analysis_id: str
    created_at: str = Field(default_factory=utc_now)
    language: dict = Field(default_factory=dict)
    layers: dict[str, LayerResult] = Field(default_factory=dict)
    indicators: dict = Field(default_factory=dict)
    risk: dict = Field(default_factory=dict)
    response: dict = Field(default_factory=dict)
    evidence: list[Evidence] = Field(default_factory=list)
    input_source: str = "pasted_text"
    limitations: list[str] = Field(default_factory=list)
