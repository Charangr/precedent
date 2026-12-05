"""AI Risk Score adapted from CVSS v3.1 and the NIST AI RMF.

    AI Risk Score = 10 * (w_H * H + w_S * S + w_A * A)

    CVSS Impact        -> Harm (H)
    CVSS Scope         -> Stakeholder impact (S)
    CVSS Exploitability-> Accountability gap (A)

Each dimension is in [0, 1] and comes with a list of human-readable reasons, so
every score is auditable. Weights default to the paper's (0.40, 0.35, 0.25) and
can be overridden via environment variables or per request.
"""
from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field

from .extraction import VULNERABLE, IncidentRecord

DEFAULT_WEIGHTS = (0.40, 0.35, 0.25)
CRITICAL_FLOOR = 6.7

TYPE_HARM = {
    "safety": 0.75, "privacy": 0.55, "bias": 0.55, "fraud": 0.6, "misinformation": 0.5,
    "security": 0.55, "hallucination": 0.4, "intellectual_property": 0.3, "labour": 0.4, "other": 0.3,
}
SEVERITY_HARM = {"low": 0.2, "medium": 0.45, "high": 0.7, "critical": 0.95}

SCALE_WORDS = [
    (r"\b(millions|billion|nationwide|worldwide|global(ly)?)\b", 0.35, "large-scale reach"),
    (r"\b(thousands|hundreds of thousands|across the country)\b", 0.25, "wide reach"),
    (r"\b(hundreds|dozens)\b", 0.1, "moderate reach"),
]
NEGLIGENCE = [
    (r"\b(despite|ignored)\b.{0,40}\b(warnings?|concerns|complaints)\b", 0.3, "warnings were ignored"),
    (r"\b(knew|were aware|was aware|internal (memo|documents?))\b", 0.25, "organisation had prior knowledge"),
    (r"\b(deliberately|intentionally|knowingly)\b", 0.35, "intentional misuse"),
    (r"\bno human (oversight|review)|without (human )?(oversight|review|testing)\b", 0.25, "no human oversight"),
    (r"\b(failed to|did not|didn't) (disclose|test|notify|inform|audit)\b", 0.2, "failure to test/disclose"),
    (r"\b(denied|refused to comment|declined to comment|disagreed with the ruling)\b", 0.1, "no public accountability"),
    (r"\b(disabled|switched off|turned off)\b.{0,40}\b(braking|safety|monitoring)\b|\b(braking|safety)\b.{0,30}\b(had been|was) disabled\b", 0.25, "safety feature disabled"),
    (r"\b(without consent|did not verify|without (verification|review))\b", 0.2, "missing consent or verification"),
]
MITIGATION = [
    (r"\b(recalled|suspended|paused|withdrew|shut down|pulled)\b", -0.15, "system withdrawn/suspended"),
    (r"\b(apologi[sz]ed|fixed|patched|updated the model|compensat)\w*", -0.1, "remediation reported"),
]


@dataclass
class RiskScore:
    score: float
    band: str
    harm: float
    stakeholder: float
    accountability: float
    weights: tuple[float, float, float]
    reasons: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def weights_from_env() -> tuple[float, float, float]:
    raw = os.getenv("RISK_WEIGHTS", "")
    try:
        w = tuple(float(x) for x in raw.split(","))
        if len(w) == 3 and abs(sum(w) - 1.0) < 1e-6:
            return w  # type: ignore[return-value]
    except ValueError:
        pass
    return DEFAULT_WEIGHTS


def band_for(score: float) -> str:
    """Bands from the paper: Low 0-3.3, Medium 3.4-6.6, High 6.7-10."""
    if score >= 6.7:
        return "high"
    if score >= 3.4:
        return "medium"
    return "low"


def _clip(x: float) -> float:
    return round(max(0.0, min(1.0, x)), 3)


def score_incident(rec: IncidentRecord, text: str,
                   weights: tuple[float, float, float] | None = None) -> RiskScore:
    w = weights or weights_from_env()
    low = text.lower()
    reasons: dict[str, list[str]] = {"harm": [], "stakeholder": [], "accountability": []}

    # Harm: blend of incident type prior and observed severity.
    h_type, h_sev = TYPE_HARM.get(rec.incident_type, 0.3), SEVERITY_HARM[rec.severity]
    harm = 0.35 * h_type + 0.65 * h_sev
    reasons["harm"].append(f"type '{rec.incident_type}' prior {h_type:.2f}")
    reasons["harm"].append(f"severity '{rec.severity}' {h_sev:.2f}")

    # Stakeholder impact: breadth, vulnerability and scale.
    n = len(rec.stakeholders)
    stake = min(0.4, 0.15 * n)
    if n:
        reasons["stakeholder"].append(f"{n} affected group(s): {', '.join(rec.stakeholders)}")
    vulnerable = [s for s in rec.stakeholders if s in VULNERABLE]
    if vulnerable:
        stake += 0.2
        reasons["stakeholder"].append(f"vulnerable groups: {', '.join(vulnerable)}")
    for pat, bump, why in SCALE_WORDS:
        if re.search(pat, low):
            stake += bump
            reasons["stakeholder"].append(why)
            break
    if rec.sector in ("healthcare", "justice", "finance", "employment", "government", "transportation"):
        stake += 0.1
        reasons["stakeholder"].append(f"high-stakes sector '{rec.sector}'")
    if not reasons["stakeholder"]:
        stake = 0.15
        reasons["stakeholder"].append("stakeholders unclear; default 0.15")

    # Accountability gap: negligence/intent minus mitigation.
    acc = 0.3
    reasons["accountability"].append("baseline 0.30")
    for pat, delta, why in NEGLIGENCE + MITIGATION:
        if re.search(pat, low):
            acc += delta
            reasons["accountability"].append(f"{why} ({delta:+.2f})")

    H, S, A = _clip(harm), _clip(stake), _clip(acc)
    score = round(10 * (w[0] * H + w[1] * S + w[2] * A), 2)
    # Critical-harm floor (extension to the paper's formula): a weighted average can
    # dilute loss of life with low stakeholder/accountability terms. CVSS likewise
    # treats a maximal impact as severe regardless of other metrics.
    if rec.severity == "critical" and score < CRITICAL_FLOOR:
        reasons["harm"].append(f"critical-harm floor applied ({score:.2f} -> {CRITICAL_FLOOR})")
        score = CRITICAL_FLOOR
    return RiskScore(score, band_for(score), H, S, A, w, reasons)
