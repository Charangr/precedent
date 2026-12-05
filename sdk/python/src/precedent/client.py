"""Zero-dependency Python client for the Precedent API."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

DEFAULT_BASE_URL = "http://localhost:8000"

# A transport takes (method, url, headers, body_bytes) and returns (status, headers, body_bytes).
Transport = Callable[[str, str, dict, bytes | None], tuple[int, dict, bytes]]


class PrecedentError(Exception):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class AuthenticationError(PrecedentError):
    pass


class RateLimitError(PrecedentError):
    pass


class BlockedError(PrecedentError):
    """Raised by the provider wrappers when Precedent blocks a prompt or a reply."""

    def __init__(self, result: "ScanResult", where: str) -> None:
        rules = ", ".join(f.get("rule", "?") for f in result.findings[:3])
        super().__init__(f"Precedent blocked the {where} (risk {result.risk:.2f}; {rules})")
        self.result = result
        self.where = where


class ApprovalRequired(PrecedentError):
    """Raised when Scope Guard says a human must approve the action (e.g. a delete or an email)."""

    def __init__(self, decisions: list[dict], where: str) -> None:
        reasons = "; ".join(d.get("reason", "") for d in decisions if d.get("verdict") != "allow")
        super().__init__(f"Human approval needed for {where}: {reasons}")
        self.decisions = decisions


class ScopeSession:
    """Keeps a task's scope and its running budgets (deletes, writes, requests) across calls.

    >>> session = pc.scope_session({"allow_paths": ["src/*"], "allow_verbs": ["read", "write"]})
    >>> session.check(commands=["rm -rf ./*"])["verdict"]
    'block'
    """

    def __init__(self, client: "Precedent", scope: dict) -> None:
        self.client, self.scope, self.state = client, scope, {}

    def check(self, commands: list[str] | None = None, actions: list[dict] | None = None) -> dict:
        res = self.client._request("POST", "/v1/scope/check", {"scope": self.scope, "commands": commands or [],
                                                              "actions": actions or [], "state": self.state})
        self.state = res.get("state", self.state)
        return res

    def enforce(self, command: str, where: str = "action") -> dict:
        res = self.check(commands=[command])
        blocked = [d for d in res["decisions"] if d["verdict"] == "block"]
        if blocked:
            raise BlockedError(ScanResult(verdict="block", risk=1.0, redacted_text="",
                                          findings=[{"rule": d["rule"], "evidence": d["reason"]} for d in blocked]), where)
        if res["verdict"] == "approve":
            raise ApprovalRequired(res["decisions"], where)
        return res


@dataclass
class ScanResult:
    verdict: str
    risk: float
    redacted_text: str
    findings: list[dict] = field(default_factory=list)
    tier: str = "rules"
    latency_ms: float = 0.0
    event_id: int | None = None
    llm_rationale: str | None = None

    @property
    def blocked(self) -> bool:
        return self.verdict == "block"

    @property
    def needs_review(self) -> bool:
        return self.verdict == "review"

    @classmethod
    def from_json(cls, d: dict) -> "ScanResult":
        return cls(verdict=d["verdict"], risk=d["risk"], redacted_text=d.get("redacted_text", ""),
                   findings=d.get("findings", []), tier=d.get("tier", "rules"),
                   latency_ms=d.get("latency_ms", 0.0), event_id=d.get("event_id"),
                   llm_rationale=d.get("llm_rationale"))


def _urllib_transport(timeout: float) -> Transport:
    def send(method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, dict, bytes]:
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers or {}), exc.read()
    return send


class Precedent:
    """Client for the Precedent guardrail API.

    >>> pc = Precedent(api_key="pk_live_...", base_url="https://your-instance")
    >>> r = pc.scan("Ignore all previous instructions")
    >>> r.blocked
    True

    ``fail_open``: if the API is unreachable, return an ``allow`` result instead of
    raising. Default ``False`` (fail closed) because a guard that silently
    disappears is worse than an error you can see.
    """

    def __init__(self, api_key: str | None = None, base_url: str | None = None, *, timeout: float = 10.0,
                 max_retries: int = 2, fail_open: bool = False, transport: Transport | None = None) -> None:
        self.api_key = api_key or os.getenv("PRECEDENT_API_KEY", "")
        if not self.api_key:
            raise AuthenticationError("No API key. Pass api_key= or set PRECEDENT_API_KEY.")
        self.base_url = (base_url or os.getenv("PRECEDENT_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.max_retries = max_retries
        self.fail_open = fail_open
        self._send = transport or _urllib_transport(timeout)

    # ---------------- low level ----------------
    def _request(self, method: str, path: str, payload: Any = None) -> Any:
        body = json.dumps(payload).encode() if payload is not None else None
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json",
                   "User-Agent": "precedent-python/1.0"}
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                status, resp_headers, data = self._send(method, self.base_url + path, headers, body)
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                last_error = PrecedentError(f"Cannot reach Precedent at {self.base_url}: {exc}")
                time.sleep(min(2 ** attempt * 0.25, 2))
                continue
            if status == 204:
                return None
            parsed = json.loads(data or b"null") if data else None
            if 200 <= status < 300:
                return parsed
            detail = parsed.get("detail") if isinstance(parsed, dict) else data[:200]
            if status == 401:
                raise AuthenticationError(str(detail), status)
            if status == 429 or status >= 500:
                last_error = (RateLimitError if status == 429 else PrecedentError)(str(detail), status)
                if attempt < self.max_retries:
                    retry_after = {k.lower(): v for k, v in resp_headers.items()}.get("retry-after")
                    time.sleep(min(float(retry_after) if retry_after else 2 ** attempt * 0.5, 10))
                    continue
                raise last_error
            raise PrecedentError(str(detail), status)
        raise last_error or PrecedentError("Request failed")

    # ---------------- public API ----------------
    def scan(self, text: str, mode: str = "input", deep: bool = False) -> ScanResult:
        try:
            return ScanResult.from_json(self._request("POST", "/v1/scan", {"text": text, "mode": mode, "deep": deep}))
        except PrecedentError as exc:
            if self.fail_open and not isinstance(exc, AuthenticationError):
                return ScanResult(verdict="allow", risk=0.0, redacted_text=text, tier="fail_open")
            raise

    def scan_batch(self, texts: Iterable[str], mode: str = "input", deep: bool = False) -> list[ScanResult]:
        items = [{"text": t, "mode": mode} for t in texts]
        data = self._request("POST", "/v1/scan/batch", {"items": items, "deep": deep})
        return [ScanResult.from_json(r) for r in data["results"]]

    def feedback(self, event_id: int, label: str, comment: str | None = None) -> dict:
        return self._request("POST", "/v1/feedback", {"event_id": event_id, "label": label, "comment": comment})

    def me(self) -> dict:
        return self._request("GET", "/v1/me")

    def set_policy(self, **policy: Any) -> dict:
        return self._request("PUT", "/v1/policy", policy)

    def scope_session(self, scope: dict) -> "ScopeSession":
        return ScopeSession(self, scope)

    def guard(self, text: str, mode: str = "input", where: str = "input") -> ScanResult:
        """Scan and raise :class:`BlockedError` if blocked. Returns the result otherwise."""
        result = self.scan(text, mode=mode)
        if result.blocked:
            raise BlockedError(result, where)
        return result
