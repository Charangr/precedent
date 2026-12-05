"""Scenario-based (counterfactual) robustness testing.

Surface edits -- swapping the organisation, the location or the affected group --
should not change the *meaning* of an incident. We perturb the article, re-run
extraction and scoring, and report how many invariant fields stayed the same.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Callable

from .extraction import IncidentRecord, extract_rules
from .scoring import score_incident

ORG_SWAPS = {"Tesla": "Waymo", "Waymo": "Tesla", "Uber": "Lyft", "Google": "Microsoft", "Microsoft": "Google",
             "Amazon": "Walmart", "OpenAI": "Anthropic", "Meta": "Snap", "Facebook": "Snapchat"}
PLACE_SWAPS = {"California": "Berlin", "Arizona": "Bavaria", "London": "Dublin", "New York": "Mumbai",
               "Texas": "Ontario", "India": "Brazil", "UK": "Canada", "US": "EU"}
GROUP_SWAPS = {"patients": "students", "students": "patients", "job applicants": "loan applicants",
               "customers": "clients", "pedestrians": "cyclists", "women": "older workers"}

INVARIANT_FIELDS = ("incident_type", "severity", "sector", "risk_band")


@dataclass
class Variant:
    kind: str
    change: str
    record: dict
    risk_score: float
    risk_band: str
    consistent_fields: dict[str, bool]


@dataclass
class RobustnessReport:
    baseline: dict
    variants: list[Variant] = field(default_factory=list)
    consistency: float = 1.0

    def to_dict(self) -> dict:
        return asdict(self)


def _swap(text: str, table: dict[str, str]) -> tuple[str, str] | None:
    for a, b in table.items():
        if re.search(rf"\b{re.escape(a)}\b", text):
            return re.sub(rf"\b{re.escape(a)}\b", b, text), f"{a} -> {b}"
    return None


def run(text: str, extractor: Callable[[str], IncidentRecord] = extract_rules) -> RobustnessReport:
    base = extractor(text)
    base_score = score_incident(base, text)
    baseline = {**base.to_dict(), "risk_score": base_score.score, "risk_band": base_score.band}
    report = RobustnessReport(baseline=baseline)

    checks = 0
    passed = 0
    for kind, table in (("organisation", ORG_SWAPS), ("location", PLACE_SWAPS), ("stakeholder", GROUP_SWAPS)):
        swapped = _swap(text, table)
        if not swapped:
            continue
        new_text, change = swapped
        rec = extractor(new_text)
        sc = score_incident(rec, new_text)
        current = {**rec.to_dict(), "risk_band": sc.band}
        fields = {f: current[f] == baseline[f] for f in INVARIANT_FIELDS}
        if kind == "organisation":
            new_org = change.split(" -> ")[1]
            fields["organization_tracks_swap"] = (rec.organization or "") == new_org
        checks += len(fields)
        passed += sum(fields.values())
        report.variants.append(Variant(kind, change, rec.to_dict(), sc.score, sc.band, fields))

    report.consistency = round(passed / checks, 3) if checks else 1.0
    return report
