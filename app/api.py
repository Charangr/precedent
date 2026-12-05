"""JSON API (documented automatically at /docs)."""
from __future__ import annotations

import json
import re
import urllib.error
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import settings
from .core import evaluate, robustness
from .core.scope import replay as scope_replay
from .core.world_ids import LAWS, REGIONS, WORLD_RULES
from .core.extraction import extract
from .core.scoring import score_incident
from .db import get_db
from .models import ApiKey, Feedback, GuardRule, Incident, ScanEvent
from .schemas import (ExtractPreview, IncidentCreate, IncidentOut, RuleCreate, RuleOut, RuleUpdate,
                      ScanRequest, ScanResponse)
from .security import rate_limit, require_admin
from .services import create_incident, fetch_newsapi, guard_service

router = APIRouter(prefix="/api")


# ---------------- guard ----------------
@router.post("/scan", response_model=ScanResponse, dependencies=[Depends(rate_limit)], tags=["guard"])
def scan(req: ScanRequest, db: Session = Depends(get_db)):
    """Scan a prompt, model output or tool command. Raw text is never stored."""
    result, event_id = guard_service.scan(db, req.text, req.mode, req.deep)
    return {**result.to_dict(), "event_id": event_id}


@router.get("/events", tags=["guard"])
def events(limit: int = Query(50, le=500), db: Session = Depends(get_db)):
    rows = db.scalars(select(ScanEvent).order_by(ScanEvent.id.desc()).limit(limit)).all()
    return [{"id": e.id, "created_at": e.created_at, "mode": e.mode, "verdict": e.verdict, "risk": e.risk,
             "tier": e.tier, "latency_ms": e.latency_ms, "preview": e.redacted_preview,
             "rules": [f["rule"] for f in e.findings]} for e in rows]


@router.get("/evaluation", tags=["guard"])
def evaluation():
    """Run the bundled labelled evaluation set against the live guard (rules + active incident rules)."""
    rep = evaluate.run(lambda t, m: guard_service.engine.scan(t, m))
    return rep.__dict__


# ---------------- incidents ----------------
@router.post("/extract", tags=["incidents"], dependencies=[Depends(rate_limit)])
def extract_preview(req: ExtractPreview):
    """Extract + score without saving (try-it endpoint)."""
    rec = extract(req.text, guard_service.llm)
    sc = score_incident(rec, req.text)
    return {"record": rec.to_dict(), "score": sc.to_dict(), "robustness": robustness.run(req.text).to_dict()}


@router.post("/incidents", response_model=IncidentOut, status_code=201, tags=["incidents"],
             dependencies=[Depends(require_admin)])
def add_incident(req: IncidentCreate, db: Session = Depends(get_db)):
    return create_incident(db, req.title, req.text, str(req.url) if req.url else None)


@router.get("/incidents", response_model=list[IncidentOut], tags=["incidents"])
def list_incidents(band: str | None = None, incident_type: str | None = None, q: str | None = None,
                   limit: int = Query(100, le=500), db: Session = Depends(get_db)):
    stmt = select(Incident)
    if band:
        stmt = stmt.where(Incident.risk_band == band)
    if incident_type:
        stmt = stmt.where(Incident.incident_type == incident_type)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(Incident.title.ilike(like) | Incident.organization.ilike(like) | Incident.summary.ilike(like))
    return db.scalars(stmt.order_by(Incident.risk_score.desc()).limit(limit)).all()


@router.get("/incidents/{incident_id}", response_model=IncidentOut, tags=["incidents"])
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found")
    return inc


@router.delete("/incidents/{incident_id}", status_code=204, tags=["incidents"], dependencies=[Depends(require_admin)])
def delete_incident(incident_id: int, db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found")
    db.delete(inc)
    db.commit()


@router.post("/ingest/newsapi", tags=["incidents"], dependencies=[Depends(require_admin)])
def ingest_newsapi(query: str = '"AI" AND (bias OR deepfake OR chatbot OR "self-driving" OR "facial recognition")',
                   page_size: int = Query(20, le=100), db: Session = Depends(get_db)):
    """Pull fresh articles from NewsAPI (needs NEWSAPI_KEY), extract and score them."""
    if not settings.newsapi_key:
        raise HTTPException(400, "NEWSAPI_KEY is not configured")
    try:
        articles = fetch_newsapi(settings.newsapi_key, query, page_size)
    except (urllib.error.URLError, TimeoutError) as exc:
        raise HTTPException(502, f"NewsAPI request failed: {exc}") from exc
    known = set(db.scalars(select(Incident.url).where(Incident.url.is_not(None))).all())
    added = [create_incident(db, a["title"], a["text"], a["url"]).id for a in articles if a["url"] not in known]
    return {"fetched": len(articles), "added": len(added), "ids": added}


# ---------------- rules (incident -> guard feedback loop) ----------------
@router.get("/rules", response_model=list[RuleOut], tags=["rules"])
def list_rules(status: str | None = None, db: Session = Depends(get_db)):
    stmt = select(GuardRule).order_by(GuardRule.id.desc())
    if status:
        stmt = stmt.where(GuardRule.status == status)
    return db.scalars(stmt).all()


@router.post("/rules", response_model=RuleOut, status_code=201, tags=["rules"], dependencies=[Depends(require_admin)])
def add_rule(req: RuleCreate, db: Session = Depends(get_db)):
    if req.is_regex:
        try:
            re.compile(req.pattern)
        except re.error as exc:
            raise HTTPException(422, f"Invalid regex: {exc}") from exc
    if req.incident_id and not db.get(Incident, req.incident_id):
        raise HTTPException(404, "Incident not found")
    rule = GuardRule(**req.model_dump())
    db.add(rule)
    db.commit()
    guard_service.reload_rules(db)
    return rule


@router.patch("/rules/{rule_id}", response_model=RuleOut, tags=["rules"], dependencies=[Depends(require_admin)])
def update_rule(rule_id: int, req: RuleUpdate, db: Session = Depends(get_db)):
    rule = db.get(GuardRule, rule_id)
    if not rule:
        raise HTTPException(404, "Rule not found")
    rule.status = req.status
    db.commit()
    guard_service.reload_rules(db)
    return rule


@router.delete("/rules/{rule_id}", status_code=204, tags=["rules"], dependencies=[Depends(require_admin)])
def delete_rule(rule_id: int, db: Session = Depends(get_db)):
    rule = db.get(GuardRule, rule_id)
    if not rule:
        raise HTTPException(404, "Rule not found")
    db.delete(rule)
    db.commit()
    guard_service.reload_rules(db)


# ---------------- stats ----------------
@router.get("/stats", tags=["stats"])
def stats(db: Session = Depends(get_db)):
    def grouped(col):
        return dict(db.execute(select(col, func.count()).group_by(col)).all())

    return {
        "incidents": db.scalar(select(func.count(Incident.id))) or 0,
        "avg_risk": round(db.scalar(select(func.avg(Incident.risk_score))) or 0, 2),
        "by_band": grouped(Incident.risk_band),
        "by_type": grouped(Incident.incident_type),
        "by_sector": grouped(Incident.sector),
        "scans": db.scalar(select(func.count(ScanEvent.id))) or 0,
        "by_verdict": grouped(ScanEvent.verdict),
        "avg_latency_ms": round(db.scalar(select(func.avg(ScanEvent.latency_ms))) or 0, 3),
        "rules_active": db.scalar(select(func.count(GuardRule.id)).where(GuardRule.status == "active")) or 0,
        "rules_proposed": db.scalar(select(func.count(GuardRule.id)).where(GuardRule.status == "proposed")) or 0,
        "api_keys": db.scalar(select(func.count(ApiKey.id)).where(ApiKey.revoked.is_(False))) or 0,
        "feedback_open": db.scalar(select(func.count(Feedback.id)).where(Feedback.label != "correct")) or 0,
        "llm_enabled": guard_service.llm.enabled,
        "llm_model": guard_service.llm.config.model or None,
    }


# ---------------- admin: consumers & feedback ----------------
@router.get("/keys", tags=["admin"], dependencies=[Depends(require_admin)])
def admin_keys(db: Session = Depends(get_db)):
    rows = db.scalars(select(ApiKey).order_by(ApiKey.id.desc())).all()
    return [{"id": k.id, "name": k.name, "prefix": k.prefix, "revoked": k.revoked, "created_at": k.created_at,
             "last_used_at": k.last_used_at, "monthly_quota": k.monthly_quota} for k in rows]


@router.get("/feedback", tags=["admin"], dependencies=[Depends(require_admin)])
def admin_feedback(db: Session = Depends(get_db)):
    rows = db.execute(select(Feedback, ScanEvent).join(ScanEvent, Feedback.event_id == ScanEvent.id)
                      .order_by(Feedback.id.desc()).limit(200)).all()
    return [{"id": f.id, "label": f.label, "comment": f.comment, "created_at": f.created_at,
             "event_id": e.id, "verdict": e.verdict, "preview": e.redacted_preview,
             "rules": [x["rule"] for x in e.findings]} for f, e in rows]


# ---------------- scope replays & world coverage (public) ----------------
@router.get("/scope/replays", tags=["scope"])
def scope_replays():
    """Recent agent incidents, reconstructed and replayed through Scope Guard."""
    path = Path(__file__).resolve().parents[1] / "data" / "scope_replays.json"
    scenarios = json.loads(path.read_text(encoding="utf-8"))
    return [{**{k: v for k, v in sc.items() if k != "steps"}, "result": scope_replay(sc)} for sc in scenarios]


@router.get("/coverage", tags=["stats"])
def coverage():
    """Which national identifiers are detected, grouped by region, with the governing law."""
    return {"regions": REGIONS, "laws": LAWS,
            "identifiers": [{"rule": n, "country": c, "jurisdiction": j, "law": LAWS[j], "checksum": bool(v),
                             "needs_context": bool(ctx)} for n, c, j, _p, _s, v, ctx, _f in WORLD_RULES]}
