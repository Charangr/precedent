"""Per-API-key policies: each consumer tunes the guard to their risk appetite.

Example policy JSON::

    {"block_at": 0.8, "review_at": 0.4,
     "disabled_scanners": ["pii"],
     "blocklist": ["project falcon", "internal-only"],
     "redact_only": false}
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .world_ids import LAWS
from .guard import BLOCK_AT, SEVERITY_SCORE, UNCERTAIN_AT, Finding, GuardResult, combine

SCANNERS = ("prompt_injection", "pii", "secrets", "tool_use", "harmful_content", "incident_rule", "blocklist",
            "sensitive", "credential_request")


@dataclass
class Policy:
    block_at: float = BLOCK_AT
    review_at: float = UNCERTAIN_AT
    disabled_scanners: list[str] = field(default_factory=list)
    blocklist: list[str] = field(default_factory=list)
    redact_only: bool = False  # never block; just return redacted text (e.g. logging pipelines)
    # Only enforce personal-data rules for these jurisdictions (empty = all). GLOBAL items always apply.
    jurisdictions: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict | None) -> "Policy":
        data = data or {}
        p = cls(
            block_at=float(data.get("block_at", BLOCK_AT)),
            review_at=float(data.get("review_at", UNCERTAIN_AT)),
            disabled_scanners=[s for s in data.get("disabled_scanners", []) if s in SCANNERS],
            blocklist=[str(t)[:100] for t in data.get("blocklist", [])][:200],
            redact_only=bool(data.get("redact_only", False)),
            jurisdictions=[str(j).upper() for j in data.get("jurisdictions", []) if str(j).upper() in LAWS],
        )
        p.validate()
        return p

    def validate(self) -> None:
        if not 0 < self.review_at <= self.block_at <= 1:
            raise ValueError("need 0 < review_at <= block_at <= 1")

    def to_dict(self) -> dict:
        return asdict(self)

    def apply(self, result: GuardResult, text: str) -> GuardResult:
        findings = [f for f in result.findings if f.scanner not in self.disabled_scanners]
        if self.jurisdictions:
            keep = set(self.jurisdictions) | {"GLOBAL", "INTL"}
            findings = [f for f in findings if not f.jurisdiction or f.jurisdiction in keep]
        if "blocklist" not in self.disabled_scanners:
            for term in self.blocklist:
                m = re.search(re.escape(term), text, re.IGNORECASE)
                if m:
                    findings.append(Finding("blocklist", term, "high", SEVERITY_SCORE["high"], m.group(0)))
        result.findings = sorted(findings, key=lambda f: f.score, reverse=True)
        # Keep an LLM-escalated risk if it was higher than the rule-only risk.
        result.risk = max(combine(findings), result.risk if result.tier != "rules" else 0.0)
        if self.redact_only:
            result.verdict = "allow"
        elif result.risk >= self.block_at:
            result.verdict = "block"
        elif result.risk >= self.review_at:
            result.verdict = "review"
        else:
            result.verdict = "allow"
        return result
