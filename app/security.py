"""Authentication (admin key + public API keys) and rate limiting."""
from __future__ import annotations

import hmac
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .core.keys import hash_key, looks_like_key
from .db import get_db
from .models import ApiKey


def require_admin(x_api_key: str | None = Header(default=None)) -> None:
    """Admin endpoints need X-API-Key == ADMIN_API_KEY (open only when unset, i.e. local dev)."""
    if not settings.admin_api_key:
        return
    if not x_api_key or not hmac.compare_digest(x_api_key, settings.admin_api_key):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or missing X-API-Key")


class SlidingWindow:
    """In-memory sliding-window limiter. Correct for one instance; swap for Redis when scaling out."""

    def __init__(self) -> None:
        self.hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, bucket: str, limit: int, window_s: float = 60.0) -> int:
        """Record a hit; raise 429 if over ``limit``. Returns remaining requests in the window."""
        if limit <= 0:
            return 1_000_000
        now = time.monotonic()
        q = self.hits[bucket]
        while q and now - q[0] > window_s:
            q.popleft()
        if len(q) >= limit:
            retry = int(window_s - (now - q[0])) + 1
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Rate limit exceeded",
                                headers={"Retry-After": str(retry)})
        q.append(now)
        return limit - len(q)


limiter = SlidingWindow()


def client_ip(request: Request) -> str:
    return (request.headers.get("x-forwarded-for", "").split(",")[0].strip()
            or (request.client.host if request.client else "unknown"))


def rate_limit(request: Request) -> None:
    """Per-IP limit for unauthenticated endpoints."""
    limiter.check(f"ip:{client_ip(request)}", settings.rate_limit_per_minute)


def signup_limit(request: Request) -> None:
    limiter.check(f"signup:{client_ip(request)}", settings.signups_per_hour_per_ip, window_s=3600)


def get_api_key(request: Request, authorization: str | None = Header(default=None),
                db: Session = Depends(get_db)) -> ApiKey:
    """Resolve ``Authorization: Bearer pk_live_...`` to an active key and apply its rate limit."""
    token = (authorization or "").removeprefix("Bearer ").strip()
    if not looks_like_key(token):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or malformed API key. "
                            "Send 'Authorization: Bearer pk_live_...'. Get a key at /developers",
                            headers={"WWW-Authenticate": "Bearer"})
    key = db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(token)))
    if key is None or key.revoked:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or revoked API key",
                            headers={"WWW-Authenticate": "Bearer"})
    request.state.rate_remaining = limiter.check(f"key:{key.id}", key.rate_per_minute)
    key.last_used_at = datetime.now(timezone.utc)
    return key
