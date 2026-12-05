"""Server-rendered HTML pages (Jinja2). Interactive bits call the JSON API with fetch()."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from .api import stats as stats_api
from .config import settings
from .db import get_db
from .models import GuardRule, Incident, ScanEvent

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
templates.env.globals["app_name"] = settings.app_name
templates.env.globals["admin_locked"] = bool(settings.admin_api_key)
router = APIRouter(include_in_schema=False)


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    top = db.scalars(select(Incident).order_by(Incident.risk_score.desc()).limit(6)).all()
    recent = db.scalars(select(ScanEvent).order_by(ScanEvent.id.desc()).limit(8)).all()
    return templates.TemplateResponse(request, "dashboard.html",
                                      {"s": stats_api(db), "top": top, "recent": recent, "page": "dashboard"})


@router.get("/playground", response_class=HTMLResponse)
def playground(request: Request):
    return templates.TemplateResponse(request, "playground.html", {"page": "playground"})


@router.get("/incidents", response_class=HTMLResponse)
def incidents(request: Request, band: str | None = None, db: Session = Depends(get_db)):
    stmt = select(Incident).order_by(Incident.risk_score.desc())
    if band in ("low", "medium", "high"):
        stmt = stmt.where(Incident.risk_band == band)
    return templates.TemplateResponse(request, "incidents.html",
                                      {"items": db.scalars(stmt).all(), "band": band, "page": "incidents"})


@router.get("/incidents/{incident_id}", response_class=HTMLResponse)
def incident_detail(incident_id: int, request: Request, db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "incident.html", {"inc": inc, "page": "incidents"})


@router.get("/rules", response_class=HTMLResponse)
def rules(request: Request, db: Session = Depends(get_db)):
    rows = db.scalars(select(GuardRule).order_by(GuardRule.status, GuardRule.id.desc())).all()
    return templates.TemplateResponse(request, "rules.html", {"rules": rows, "page": "rules"})


@router.get("/evaluation", response_class=HTMLResponse)
def evaluation(request: Request):
    return templates.TemplateResponse(request, "evaluation.html", {"page": "evaluation"})


@router.get("/developers", response_class=HTMLResponse)
def developers(request: Request):
    return templates.TemplateResponse(request, "developers.html",
                                      {"page": "developers", "public_url": settings.public_url,
                                       "signup_enabled": settings.signup_enabled,
                                       "quota": settings.default_monthly_quota,
                                       "rate": settings.default_rate_per_minute})


DEMO_PAGE = Path(__file__).resolve().parents[1] / "demo" / "index.html"


@router.get("/demo", response_class=HTMLResponse)
def demo():
    """The self-contained in-browser demo (Scope Guard replays, countries, scanner), built by demo/build_page.py."""
    if not DEMO_PAGE.exists():
        raise HTTPException(404, "Demo page not built: run python demo/build_page.py")
    return FileResponse(DEMO_PAGE, media_type="text/html")
