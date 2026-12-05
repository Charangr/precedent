"""API key generation and hashing.

Keys look like ``pk_live_<43 url-safe chars>`` (256 bits of entropy). Only the
SHA-256 hash and an 12-char display prefix are stored, so a database leak does
not expose usable keys. Because keys are high-entropy random tokens, a fast
hash is appropriate here (unlike passwords, which need bcrypt/argon2).
"""
from __future__ import annotations

import hashlib
import secrets

KEY_PREFIX = "pk_live_"


def generate_key() -> tuple[str, str, str]:
    """Return ``(plaintext_key, display_prefix, sha256_hash)``. Show the plaintext once, never store it."""
    key = KEY_PREFIX + secrets.token_urlsafe(32)
    return key, key[:12], hash_key(key)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def looks_like_key(value: str) -> bool:
    return value.startswith(KEY_PREFIX) and 40 <= len(value) <= 80
