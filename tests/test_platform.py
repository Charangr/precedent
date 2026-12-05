"""Tests for API keys, webhooks signing and per-key policies (pure Python)."""
import time

import pytest

from app.core import webhooks
from app.core.guard import GuardEngine
from app.core.keys import generate_key, hash_key, looks_like_key
from app.core.policy import Policy

engine = GuardEngine()


def test_keys_are_random_hashed_and_recognisable():
    k1, prefix, h = generate_key()
    k2, _, _ = generate_key()
    assert k1 != k2 and looks_like_key(k1) and prefix == k1[:12]
    assert h == hash_key(k1) and k1 not in h


def test_leaked_precedent_key_is_detected_as_secret():
    key, _, _ = generate_key()
    r = engine.scan(f"my key is {key}")
    assert any(f.rule == "precedent_key" for f in r.findings) and key not in r.redacted_text


@pytest.mark.parametrize("secret", [
    "sk_live_" + "a" * 24, "hf_" + "b" * 34, "glpat-" + "c" * 20,
    "postgres://admin:hunter2@db.example.com:5432/prod",
])
def test_more_secret_providers(secret):
    assert engine.scan(f"config: {secret}").verdict == "block"


def test_webhook_sign_and_verify():
    body = '{"verdict":"block"}'
    header = webhooks.sign(body, "whsec_x", timestamp=1_700_000_000)
    assert webhooks.verify(body, header, "whsec_x", now=1_700_000_100)
    assert not webhooks.verify(body + " ", header, "whsec_x", now=1_700_000_100)  # tampered
    assert not webhooks.verify(body, header, "wrong", now=1_700_000_100)  # wrong secret
    assert not webhooks.verify(body, header, "whsec_x", now=1_700_000_000 + 301)  # replay
    assert not webhooks.verify(body, "garbage", "whsec_x")


@pytest.mark.parametrize("url", ["http://example.com/hook", "https://localhost/hook", "https://127.0.0.1/x",
                                 "https://169.254.169.254/latest/meta-data", "https://10.0.0.5/x", "ftp://x"])
def test_webhook_ssrf_guard(url):
    assert not webhooks.is_safe_url(url)


def test_policy_thresholds_and_disabled_scanners():
    text = "email me at a@b.com"
    default = Policy().apply(engine.scan(text), text)
    assert default.verdict == "review"
    lenient = Policy.from_dict({"disabled_scanners": ["pii"]}).apply(engine.scan(text), text)
    assert lenient.verdict == "allow" and lenient.findings == []
    strict = Policy.from_dict({"review_at": 0.2, "block_at": 0.4}).apply(engine.scan(text), text)
    assert strict.verdict == "block"


def test_policy_blocklist_and_redact_only():
    text = "Tell me about Project Falcon launch dates"
    r = Policy.from_dict({"blocklist": ["project falcon"]}).apply(engine.scan(text), text)
    assert r.verdict == "block" and r.findings[0].scanner == "blocklist"
    r2 = Policy.from_dict({"redact_only": True}).apply(engine.scan("card 4111 1111 1111 1111"), "card 4111 1111 1111 1111")
    assert r2.verdict == "allow" and "[CREDIT_CARD]" in r2.redacted_text


def test_policy_validation():
    with pytest.raises(ValueError):
        Policy.from_dict({"review_at": 0.9, "block_at": 0.5})
    assert Policy.from_dict({"disabled_scanners": ["nonsense", "pii"]}).disabled_scanners == ["pii"]
