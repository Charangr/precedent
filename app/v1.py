"""Public, versioned API (``/v1``). Anyone can self-serve a key and start scanning.

Auth: ``Authorization: Bearer pk_live_...``. Every response from an authenticated
endpoint carries ``X-RateLimit-Remaining`` and ``X-Quota-Remaining`` headers.
"""
from __future__ import annotations

import secrets
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field, HttpUrl
from sqlalchemy.orm import Session

from .config import settings
from .core.policy import SCANNERS, Policy
from .core.scope import VERBS, Action, Scope, ScopeGuard, State, worst
from .core.webhooks import is_safe_url
from .db import get_db
from .models import ApiKey, Feedback, ScanEvent
from .schemas import ScanRequest, ScanResponse
from .security import get_api_key, signup_limit
from .services import create_api_key, month_usage, record_usage, rotate_api_key, scan_for_key

router = APIRouter(prefix="/v1")


# ---------------- schemas ----------------
class SignupRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=100, examples=["My chatbot"])
    email: EmailStr


class KeyIssued(BaseModel):
    api_key: str = Field(..., description="Shown once. Store it securely; we only keep a hash.")
    prefix: str
    monthly_quota: int
    rate_per_minute: int
    docs: str


class BatchItem(BaseModel):
    text: str = Field(..., min_length=1, max_length=20_000)
    mode: Literal["input", "output", "tool"] = "input"


class BatchRequest(BaseModel):
    items: list[BatchItem] = Field(..., min_length=1)
    deep: bool = False


class BatchResponse(BaseModel):
    results: list[ScanResponse]
    blocked: int


class PolicyIn(BaseModel):
    block_at: float = Field(0.70, gt=0, le=1)
    review_at: float = Field(0.35, gt=0, le=1)
    disabled_scanners: list[Literal[SCANNERS]] = []  # type: ignore[valid-type]
    blocklist: list[str] = Field(default_factory=list, max_length=200)
    redact_only: bool = False


class WebhookIn(BaseModel):
    url: HttpUrl


class ScopeActionIn(BaseModel):
    verb: Literal[VERBS]  # type: ignore[valid-type]
    target: str = Field("", max_length=2000)
    tool: str = Field("tool", max_length=100)
    count: int = Field(1, ge=1)


class ScopeCheckIn(BaseModel):
    scope: dict = Field(..., examples=[{"name": "fix-bug", "allow_paths": ["src/*"], "allow_verbs": ["read", "write"],
                                        "allow_domains": ["pypi.org"], "max_deletes": 0}])
    commands: list[str] = Field(default_factory=list, max_length=50)
    actions: list[ScopeActionIn] = Field(default_factory=list, max_length=50)
    state: dict = Field(default_factory=dict, description="Pass back the previous response's state to keep budgets.")


class FeedbackIn(BaseModel):
    event_id: int
    label: Literal["false_positive", "false_negative", "correct"]
    comment: str | None = Field(None, max_length=2000)


# ---------------- helpers ----------------
def _quota_guard(db: Session, key: ApiKey, needed: int, response: Response, request: Request) -> None:
    used = month_usage(db, key.id)["scans"]
    remaining = key.monthly_quota - used
    if remaining < needed:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            f"Monthly quota of {key.monthly_quota} scans reached ({used} used).")
    response.headers["X-Quota-Remaining"] = str(remaining - needed)
    response.headers["X-RateLimit-Remaining"] = str(getattr(request.state, "rate_remaining", ""))


def _key_info(db: Session, key: ApiKey) -> dict:
    return {"name": key.name, "prefix": key.prefix, "created_at": key.created_at,
            "last_used_at": key.last_used_at, "monthly_quota": key.monthly_quota,
            "rate_per_minute": key.rate_per_minute, "usage": month_usage(db, key.id),
            "policy": Policy.from_dict(key.policy).to_dict(), "webhook_url": key.webhook_url}


# ---------------- keys ----------------
@router.post("/keys", response_model=KeyIssued, status_code=201, tags=["keys"],
             dependencies=[Depends(signup_limit)])
def signup(req: SignupRequest, db: Session = Depends(get_db)):
    """Create a free API key. The plaintext key is returned **once**."""
    if not settings.signup_enabled:
        raise HTTPException(403, "Self-serve signup is disabled on this instance")
    key, plaintext = create_api_key(db, req.name, req.email,
                                    settings.default_monthly_quota, settings.default_rate_per_minute)
    return KeyIssued(api_key=plaintext, prefix=key.prefix, monthly_quota=key.monthly_quota,
                     rate_per_minute=key.rate_per_minute, docs=f"{settings.public_url}/developers")


@router.get("/me", tags=["keys"])
def me(key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    """Your key's settings and this month's usage."""
    db.commit()  # persist last_used_at
    return _key_info(db, key)


@router.post("/keys/rotate", response_model=KeyIssued, tags=["keys"])
def rotate(key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    """Issue a new key with the same settings and revoke the current one."""
    new, plaintext = rotate_api_key(db, key)
    return KeyIssued(api_key=plaintext, prefix=new.prefix, monthly_quota=new.monthly_quota,
                     rate_per_minute=new.rate_per_minute, docs=f"{settings.public_url}/developers")


@router.delete("/me", status_code=204, tags=["keys"])
def delete_me(key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    """Revoke your key and erase your personal data (name and email are anonymised)."""
    key.revoked = True
    key.email = f"deleted-{key.id}@invalid"
    key.name = "deleted"
    key.webhook_url = key.webhook_secret = None
    db.commit()


# ---------------- scanning ----------------
@router.post("/scan", response_model=ScanResponse, tags=["scan"])
def scan(req: ScanRequest, request: Request, response: Response,
         key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    """Scan a user prompt (`input`), a model reply (`output`) or an agent tool call (`tool`)."""
    _quota_guard(db, key, 1, response, request)
    result, event_id = scan_for_key(db, key, req.text, req.mode, req.deep)
    return {**result.to_dict(), "event_id": event_id}


@router.post("/scan/batch", response_model=BatchResponse, tags=["scan"])
def scan_batch(req: BatchRequest, request: Request, response: Response,
               key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    """Scan up to `MAX_BATCH` texts in one call (e.g. all retrieved RAG chunks)."""
    if len(req.items) > settings.max_batch:
        raise HTTPException(422, f"At most {settings.max_batch} items per batch")
    _quota_guard(db, key, len(req.items), response, request)
    results = []
    for item in req.items:
        r, event_id = scan_for_key(db, key, item.text, item.mode, req.deep)
        results.append({**r.to_dict(), "event_id": event_id})
    return {"results": results, "blocked": sum(r["verdict"] == "block" for r in results)}


# ---------------- scope guard ----------------
@router.post("/scope/check", tags=["scope"])
def scope_check(req: ScopeCheckIn, request: Request, response: Response,
                key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    """Check agent actions (shell commands or structured actions) against a task scope before running them.

    Stateless: budgets (deletes, writes, requests) are carried in `state`, so send back the state you received.
    """
    if not (req.commands or req.actions):
        raise HTTPException(422, "Send at least one command or action")
    try:
        scope = Scope.from_dict(req.scope)
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, f"Invalid scope: {exc}") from exc
    _quota_guard(db, key, 1, response, request)
    st = State(**{k: int(v) for k, v in req.state.items() if k in State.__dataclass_fields__})
    guard = ScopeGuard(scope, st)
    decisions = [d for c in req.commands for d in guard.check_command(c)]
    decisions += [guard.check(Action(a.verb, a.target, a.tool, a.count)) for a in req.actions]
    record_usage(db, key.id, 1, int(worst(decisions) == "block"))
    db.commit()
    return {"verdict": worst(decisions), "decisions": [d.to_dict() for d in decisions], "state": guard.state.to_dict()}


# ---------------- configuration ----------------
@router.put("/policy", tags=["config"])
def set_policy(p: PolicyIn, key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    """Tune thresholds, disable scanners, add your own blocked terms."""
    try:
        policy = Policy.from_dict(p.model_dump())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    key.policy = policy.to_dict()
    db.commit()
    return key.policy


@router.put("/webhook", tags=["config"])
def set_webhook(w: WebhookIn, key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    """Get a signed POST whenever a scan is blocked. The secret is returned once."""
    url = str(w.url)
    if not is_safe_url(url):
        raise HTTPException(422, "Webhook URL must be https and resolve to a public address")
    key.webhook_url = url
    key.webhook_secret = "whsec_" + secrets.token_urlsafe(24)
    db.commit()
    return {"url": url, "secret": key.webhook_secret,
            "verify": "HMAC-SHA256 of f'{t}.{body}' with this secret; header Precedent-Signature: t=..,v1=.."}


@router.delete("/webhook", status_code=204, tags=["config"])
def delete_webhook(key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    key.webhook_url = key.webhook_secret = None
    db.commit()


# ---------------- feedback ----------------
@router.post("/feedback", status_code=201, tags=["feedback"])
def feedback(f: FeedbackIn, key: ApiKey = Depends(get_api_key), db: Session = Depends(get_db)):
    """Report a wrong verdict. Reports feed the rule-review queue in the dashboard."""
    event = db.get(ScanEvent, f.event_id)
    if not event or event.api_key_id != key.id:
        raise HTTPException(404, "Scan event not found for this key")
    db.add(Feedback(event_id=event.id, api_key_id=key.id, label=f.label, comment=f.comment))
    db.commit()
    return {"status": "thanks", "event_id": event.id, "label": f.label}


@router.get("/health", tags=["meta"])
def health():
    return {"status": "ok", "version": "1.0"}
