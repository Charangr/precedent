from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl


class ScanRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=20_000)
    mode: Literal["input", "output", "tool"] = "input"
    deep: bool = Field(False, description="Escalate allowed inputs to the LLM tier too (slower).")


class FindingOut(BaseModel):
    scanner: str
    rule: str
    severity: str
    score: float
    evidence: str
    view: str
    source: str


class ScanResponse(BaseModel):
    verdict: Literal["allow", "review", "block"]
    risk: float
    tier: str
    latency_ms: float
    redacted_text: str
    findings: list[FindingOut]
    llm_rationale: str | None = None
    event_id: int | None = None


class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=300)
    text: str = Field(..., min_length=40, max_length=20_000)
    url: HttpUrl | None = None


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    url: str | None
    summary: str
    incident_type: str
    organization: str | None
    incident_date: str | None
    severity: str
    stakeholders: list[str]
    sector: str
    attack_pattern: str | None
    extractor: str
    reasoning: str | None
    risk_score: float
    risk_band: str
    harm: float
    stakeholder_impact: float
    accountability: float
    score_reasons: dict
    robustness: float | None
    created_at: datetime


class RuleCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=80, pattern=r"^[A-Za-z0-9_\-]+$")
    pattern: str = Field(..., min_length=3, max_length=500)
    is_regex: bool = False
    severity: Literal["low", "medium", "high", "critical"] = "high"
    incident_id: int | None = None
    status: Literal["proposed", "active"] = "active"


class RuleUpdate(BaseModel):
    status: Literal["proposed", "active", "disabled"]


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    pattern: str
    is_regex: bool
    severity: str
    status: str
    hits: int
    incident_id: int | None
    created_at: datetime


class ExtractPreview(BaseModel):
    text: str = Field(..., min_length=40, max_length=20_000)
