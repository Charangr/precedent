"""Precedent: incident-informed hybrid guardrails for LLM applications."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from . import v1, web
from .api import router as api_router
from .config import settings
from .db import Base, SessionLocal, engine
from .services import guard_service, seed_samples

ROOT = Path(__file__).resolve().parents[1]
log = logging.getLogger("precedent")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def run_migrations() -> None:
    """Apply Alembic migrations on startup; fall back to create_all if Alembic isn't set up."""
    ini = ROOT / "alembic.ini"
    if ini.exists():
        from alembic import command
        from alembic.config import Config

        cfg = Config(str(ini))
        cfg.attributes["skip_logging_config"] = True  # keep the app's logging setup
        cfg.set_main_option("script_location", str(ROOT / "migrations"))
        cfg.set_main_option("sqlalchemy.url", settings.database_url)
        command.upgrade(cfg, "head")
    else:
        Base.metadata.create_all(engine)


@asynccontextmanager
async def lifespan(app: FastAPI):
    run_migrations()
    with SessionLocal() as db:
        if settings.seed_samples:
            n = seed_samples(db)
            if n:
                log.info("Seeded %d sample incidents", n)
        log.info("Loaded %d active incident rules", guard_service.reload_rules(db))
    if not settings.admin_api_key:
        log.warning("ADMIN_API_KEY is not set: admin endpoints are open. Set it in production.")
    log.info("LLM tier: %s", guard_service.llm.config.model if guard_service.llm.enabled else "disabled (rules only)")
    yield


app = FastAPI(
    title="Precedent API",
    version="1.0.0",
    description=(
        "**Guardrails that learn from real AI incidents.** Scan prompts, model outputs and agent tool calls for "
        "prompt injection, PII and secrets, dangerous commands and harmful requests.\n\n"
        "1. Get a free key: `POST /v1/keys`\n2. Call `POST /v1/scan` with `Authorization: Bearer pk_live_...`\n\n"
        "Incident analysis endpoints (`/api/...`) power the dashboard."),
    lifespan=lifespan,
    openapi_tags=[
        {"name": "scan", "description": "Public guardrail endpoints"},
        {"name": "keys", "description": "Self-serve API keys"},
        {"name": "config", "description": "Per-key policy and webhooks"},
        {"name": "scope", "description": "Scope Guard: check agent actions before they run"},
        {"name": "feedback", "description": "Report wrong verdicts"},
    ],
)
# Public API is callable from browsers; auth is a bearer header, so no cookies/credentials are allowed.
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST", "PUT", "DELETE"],
                   allow_headers=["Authorization", "Content-Type"], allow_credentials=False)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Frame-Options", "DENY")
    return response

app.mount("/static", StaticFiles(directory=ROOT / "app" / "static"), name="static")
app.include_router(v1.router)
app.include_router(api_router)
app.include_router(web.router)


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok"}
