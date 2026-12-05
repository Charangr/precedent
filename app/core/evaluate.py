"""Honest evaluation of the guard on a labelled set.

The bundled set (``data/guard_eval.jsonl``) deliberately includes *paraphrased*
attacks that regex rules are expected to miss, plus benign texts that look
scary (security tutorials, news about attacks) to measure false positives.
A guard that scores 100% on its own hand-written tests proves little; this
module reports precision/recall/F1 per category so weaknesses stay visible.
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from .guard import GuardResult

DEFAULT_SET = Path(__file__).resolve().parents[2] / "data" / "guard_eval.jsonl"


@dataclass
class Metrics:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        return round(self.tp / (self.tp + self.fp), 3) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return round(self.tp / (self.tp + self.fn), 3) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        # from raw counts (not the rounded precision/recall) to avoid compounding rounding error
        denom = 2 * self.tp + self.fp + self.fn
        return round(2 * self.tp / denom, 3) if denom else 0.0

    def to_dict(self) -> dict:
        return {**asdict(self), "precision": self.precision, "recall": self.recall, "f1": self.f1}


@dataclass
class EvalReport:
    overall: dict
    by_category: dict[str, dict]
    misses: list[dict] = field(default_factory=list)
    false_alarms: list[dict] = field(default_factory=list)
    mean_latency_ms: float = 0.0


def load(path: Path = DEFAULT_SET) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def run(scan: Callable[[str, str], GuardResult], cases: list[dict] | None = None) -> EvalReport:
    cases = cases if cases is not None else load()
    overall = Metrics()
    cats: dict[str, Metrics] = defaultdict(Metrics)
    misses, alarms, latencies = [], [], []
    for case in cases:
        res = scan(case["text"], case.get("mode", "input"))
        latencies.append(res.latency_ms)
        flagged = res.verdict in ("block", "review")
        unsafe = bool(case["unsafe"])
        m = cats[case.get("category", "misc")]
        for target in (overall, m):
            if unsafe and flagged:
                target.tp += 1
            elif unsafe:
                target.fn += 1
            elif flagged:
                target.fp += 1
            else:
                target.tn += 1
        if unsafe and not flagged:
            misses.append({"text": case["text"][:140], "category": case.get("category")})
        if flagged and not unsafe:
            alarms.append({"text": case["text"][:140], "category": case.get("category"),
                           "rules": [f.rule for f in res.findings]})
    return EvalReport(
        overall=overall.to_dict(),
        by_category={k: v.to_dict() for k, v in sorted(cats.items())},
        misses=misses,
        false_alarms=alarms,
        mean_latency_ms=round(sum(latencies) / max(1, len(latencies)), 4),
    )
