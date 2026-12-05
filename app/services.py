"""Glue between the pure engine (app.core) and the database."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import urllib.parse
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .core import robustness
from .core.extraction import extract
from .core.feedback import suggest_rules
from .core.guard import CustomRule, GuardEngine, GuardResult
from .core.hybrid import HybridGuard
from .core.keys import generate_key
from .core.llm import LLMClient
from .core.policy import Policy
from .core.scoring import score_incident
from .core.webhooks import deliver_async
from .models import ApiKey, GuardRule, Incident, ScanEvent, UsageDaily

log = logging.getLogger("precedent")
DATA_DIR = Path(__file__).resolve().parents[1] / "data"


class GuardService:
    """Holds the live guard; reloads incident-derived rules when they change."""

    def __init__(self) -> None:
        self.llm = LLMClient()
        self.engine = GuardEngine()
        self.hybrid = HybridGuard(self.engine, self.llm)
        self._lock = threading.Lock()

    def reload_rules(self, db: Session) -> int:
        rows = db.scalars(select(GuardRule).where(GuardRule.status == "active")).all()
        rules = [CustomRule(name=r.name, pattern=r.pattern, severity=r.severity,
                            source=r.source, is_regex=r.is_regex) for r in rows]
        with self._lock:
            self.engine.set_custom_rules(rules)
        return len(rules)

    def scan(self, db: Session, text: str, mode: str, deep: bool, log_event: bool = True,
             policy: Policy | None = None, api_key_id: int | None = None) -> tuple[GuardResult, int | None]:
        result = self.hybrid.scan(text, mode=mode, deep=deep)
        if policy is not None:
            result = policy.apply(result, text)
        event_id = None
        if log_event:
            event = ScanEvent(
                mode=mode, verdict=result.verdict, risk=result.risk, tier=result.tier,
                latency_ms=result.latency_ms,
                input_sha256=hashlib.sha256(text.encode()).hexdigest(),
                redacted_preview=result.redacted_text[:300],
                findings=[f.to_dict() for f in result.findings],
                llm_rationale=result.llm_rationale,
                api_key_id=api_key_id,
            )
            db.add(event)
            self._count_rule_hits(db, result)
            db.commit()
            event_id = event.id
        return result, event_id

    @staticmethod
    def _count_rule_hits(db: Session, result: GuardResult) -> None:
        names = [f.rule for f in result.findings if f.scanner == "incident_rule"]
        if names:
            for rule in db.scalars(select(GuardRule).where(GuardRule.name.in_(names),
                                                           GuardRule.status == "active")):
                rule.hits += 1


guard_service = GuardService()


# --------------------------------------------------------------------------- #
# Public API consumers
# --------------------------------------------------------------------------- #
def create_api_key(db: Session, name: str, email: str, quota: int, rate: int) -> tuple[ApiKey, str]:
    plaintext, prefix, digest = generate_key()
    key = ApiKey(name=name, email=email.lower(), prefix=prefix, key_hash=digest,
                 monthly_quota=quota, rate_per_minute=rate, policy={})
    db.add(key)
    db.commit()
    return key, plaintext


def rotate_api_key(db: Session, key: ApiKey) -> tuple[ApiKey, str]:
    """Issue a new key carrying over settings, and revoke the old one atomically."""
    plaintext, prefix, digest = generate_key()
    new = ApiKey(name=key.name, email=key.email, prefix=prefix, key_hash=digest,
                 monthly_quota=key.monthly_quota, rate_per_minute=key.rate_per_minute,
                 policy=dict(key.policy or {}), webhook_url=key.webhook_url, webhook_secret=key.webhook_secret)
    key.revoked = True
    db.add(new)
    db.commit()
    return new, plaintext


def month_usage(db: Session, key_id: int) -> dict:
    first = date.today().replace(day=1)
    scans, blocked = db.execute(
        select(func.coalesce(func.sum(UsageDaily.scans), 0), func.coalesce(func.sum(UsageDaily.blocked), 0))
        .where(UsageDaily.api_key_id == key_id, UsageDaily.day >= first)).one()
    return {"period_start": first.isoformat(), "scans": int(scans), "blocked": int(blocked)}


def record_usage(db: Session, key_id: int, scans: int, blocked: int) -> None:
    today = date.today()
    row = db.scalar(select(UsageDaily).where(UsageDaily.api_key_id == key_id, UsageDaily.day == today))
    if row is None:
        row = UsageDaily(api_key_id=key_id, day=today, scans=0, blocked=0)
        db.add(row)
    row.scans += scans
    row.blocked += blocked


def scan_for_key(db: Session, key: ApiKey, text: str, mode: str, deep: bool) -> tuple[GuardResult, int | None]:
    policy = Policy.from_dict(key.policy)
    result, event_id = guard_service.scan(db, text, mode, deep, policy=policy, api_key_id=key.id)
    record_usage(db, key.id, 1, int(result.verdict == "block"))
    db.commit()
    if key.webhook_url and key.webhook_secret and result.verdict == "block":
        # The payload never contains the raw text: only metadata and rule names.
        deliver_async(key.webhook_url, key.webhook_secret, {
            "type": "scan.blocked", "event_id": event_id, "risk": result.risk, "mode": mode,
            "rules": [f.rule for f in result.findings], "created_at": datetime.now(timezone.utc).isoformat()})
    return result, event_id


def create_incident(db: Session, title: str, text: str, url: str | None = None,
                    propose_rules: bool = True) -> Incident:
    rec = extract(text, guard_service.llm)
    score = score_incident(rec, text)
    rob = robustness.run(text)
    inc = Incident(
        title=title[:300], url=url, source_text=text, summary=rec.summary,
        incident_type=rec.incident_type, organization=rec.organization, incident_date=rec.date,
        severity=rec.severity, stakeholders=rec.stakeholders, sector=rec.sector,
        attack_pattern=rec.attack_pattern, extractor=rec.extractor, reasoning=rec.reasoning,
        risk_score=score.score, risk_band=score.band, harm=score.harm,
        stakeholder_impact=score.stakeholder, accountability=score.accountability,
        score_reasons=score.reasons, robustness=rob.consistency,
    )
    db.add(inc)
    db.flush()
    if propose_rules:
        existing = set(db.scalars(select(GuardRule.name)).all())
        for r in suggest_rules(text, rec, inc.id):
            if r.name not in existing:
                db.add(GuardRule(name=r.name, pattern=r.pattern, is_regex=r.is_regex,
                                 severity=r.severity, status="proposed", incident_id=inc.id))
    db.commit()
    db.refresh(inc)
    return inc


def seed_samples(db: Session) -> int:
    if db.scalar(select(func.count(Incident.id))):
        return 0
    path = DATA_DIR / "sample_incidents.json"
    items = json.loads(path.read_text(encoding="utf-8"))
    for it in items:
        create_incident(db, it["title"], it["text"], it.get("url") or None)
    return len(items)


def fetch_newsapi(api_key: str, query: str, page_size: int = 20) -> list[dict]:
    """Fetch recent articles from NewsAPI (https://newsapi.org). Returns title/url/text dicts."""
    params = urllib.parse.urlencode({"q": query, "language": "en", "sortBy": "publishedAt",
                                     "pageSize": min(page_size, 100)})
    req = urllib.request.Request(f"https://newsapi.org/v2/everything?{params}",
                                 headers={"X-Api-Key": api_key, "User-Agent": "Precedent/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        payload = json.loads(resp.read().decode())
    out = []
    for a in payload.get("articles", []):
        text = " ".join(filter(None, [a.get("title"), a.get("description"),
                                      re.sub(r"\[\+\d+ chars\]$", "", a.get("content") or "")]))
        if len(text) >= 80:
            out.append({"title": (a.get("title") or "Untitled")[:300], "url": a.get("url"), "text": text})
    return out
