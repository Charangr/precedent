"""Runtime configuration from environment variables (12-factor style)."""
from __future__ import annotations

import os
from dataclasses import dataclass


def _normalise_db_url(url: str) -> str:
    # Render/Heroku give "postgres://"; SQLAlchemy 2 needs "postgresql+psycopg://".
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


@dataclass(frozen=True)
class Settings:
    database_url: str = _normalise_db_url(os.getenv("DATABASE_URL", "sqlite:///./precedent.db"))
    admin_api_key: str = os.getenv("ADMIN_API_KEY", "")
    newsapi_key: str = os.getenv("NEWSAPI_KEY", "")
    rate_limit_per_minute: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))
    seed_samples: bool = os.getenv("SEED_SAMPLES", "true").lower() == "true"
    app_name: str = "Precedent"
    public_url: str = os.getenv("PUBLIC_URL", "http://localhost:8000").rstrip("/")
    signup_enabled: bool = os.getenv("SIGNUP_ENABLED", "true").lower() == "true"
    default_monthly_quota: int = int(os.getenv("DEFAULT_MONTHLY_QUOTA", "10000"))
    default_rate_per_minute: int = int(os.getenv("DEFAULT_RATE_PER_MINUTE", "60"))
    signups_per_hour_per_ip: int = int(os.getenv("SIGNUPS_PER_HOUR_PER_IP", "5"))
    max_batch: int = int(os.getenv("MAX_BATCH", "50"))


settings = Settings()
