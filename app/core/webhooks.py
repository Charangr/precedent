"""Signed outbound webhooks (Stripe-style).

Header ``Precedent-Signature: t=<unix>,v1=<hex hmac>`` where the HMAC-SHA256 is
computed over ``f"{t}.{body}"`` with the key's webhook secret. Receivers should
verify the signature and reject timestamps older than 5 minutes (replay guard).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import socket
import threading
import time
import urllib.parse
import urllib.request

log = logging.getLogger("precedent.webhooks")
TOLERANCE_S = 300


def sign(body: str, secret: str, timestamp: int | None = None) -> str:
    t = int(timestamp if timestamp is not None else time.time())
    mac = hmac.new(secret.encode(), f"{t}.{body}".encode(), hashlib.sha256).hexdigest()
    return f"t={t},v1={mac}"


def verify(body: str, header: str, secret: str, now: float | None = None) -> bool:
    try:
        parts = dict(p.split("=", 1) for p in header.split(","))
        t = int(parts["t"])
    except (KeyError, ValueError):
        return False
    if abs((now if now is not None else time.time()) - t) > TOLERANCE_S:
        return False
    expected = sign(body, secret, t).split("v1=", 1)[1]
    return hmac.compare_digest(expected, parts.get("v1", ""))


def is_safe_url(url: str) -> bool:
    """SSRF guard: only https to public addresses (no localhost / private / link-local / metadata IPs)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    return True


def deliver(url: str, secret: str, event: dict, retries: int = 3) -> bool:
    body = json.dumps(event, separators=(",", ":"), default=str)
    for attempt in range(retries):
        req = urllib.request.Request(url, data=body.encode(), method="POST", headers={
            "Content-Type": "application/json", "User-Agent": "Precedent-Webhooks/1.0",
            "Precedent-Signature": sign(body, secret)})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                if 200 <= resp.status < 300:
                    return True
        except Exception as exc:  # noqa: BLE001 - network errors of any kind are retried
            log.info("webhook attempt %d to %s failed: %s", attempt + 1, url, exc)
        time.sleep(2 ** attempt)
    return False


def deliver_async(url: str, secret: str, event: dict) -> None:
    """Fire-and-forget so webhook latency never slows the scan response."""
    if is_safe_url(url):
        threading.Thread(target=deliver, args=(url, secret, event), daemon=True).start()
