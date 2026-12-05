"""One-line guards for OpenAI and Anthropic clients, and a decorator for agent tools.

    from openai import OpenAI
    from precedent import Precedent, guard_openai

    client = guard_openai(OpenAI(), Precedent())
    client.chat.completions.create(model="gpt-4o-mini", messages=[...])  # raises BlockedError if unsafe

The wrappers patch the client instance (not the library), so other clients are unaffected.
"""
from __future__ import annotations

import functools
from typing import Any, Callable

from .client import BlockedError, Precedent, ScopeSession


def _text_of(content: Any) -> str:
    """Flatten OpenAI/Anthropic message content (str or list of parts/blocks) to text."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict):
                if block.get("type") == "tool_result":  # Anthropic tool output nested in a user turn
                    parts.append(_text_of(block.get("content")))
                else:
                    parts.append(block.get("text") or "")
            else:
                parts.append(getattr(block, "text", "") or "")
        return "\n".join(p for p in parts if p)
    return ""


def _scan_messages(pc: Precedent, messages: list, roles: tuple[str, ...] = ("user", "tool")) -> None:
    # Untrusted content arrives in user turns and tool results (indirect prompt injection).
    texts = [_text_of(m.get("content")) for m in messages if isinstance(m, dict) and m.get("role") in roles]
    texts = [t for t in texts if t.strip()]
    if not texts:
        return
    for result in pc.scan_batch(texts):
        if result.blocked:
            raise BlockedError(result, "prompt")


def guard_openai(client: Any, pc: Precedent, scan_output: bool = True) -> Any:
    original = client.chat.completions.create

    @functools.wraps(original)
    def create(*args: Any, **kwargs: Any) -> Any:
        _scan_messages(pc, kwargs.get("messages", []))
        response = original(*args, **kwargs)
        if scan_output and not kwargs.get("stream"):
            for choice in getattr(response, "choices", []) or []:
                text = getattr(getattr(choice, "message", None), "content", None) or ""
                if text:
                    pc.guard(text, mode="output", where="model output")
        return response

    client.chat.completions.create = create
    return client


def guard_anthropic(client: Any, pc: Precedent, scan_output: bool = True) -> Any:
    original = client.messages.create

    @functools.wraps(original)
    def create(*args: Any, **kwargs: Any) -> Any:
        messages = list(kwargs.get("messages", []))
        # tool_result blocks live inside user messages in the Anthropic format
        _scan_messages(pc, messages, roles=("user",))
        response = original(*args, **kwargs)
        if scan_output and not kwargs.get("stream"):
            text = _text_of(getattr(response, "content", None) or [])
            if text:
                pc.guard(text, mode="output", where="model output")
        return response

    client.messages.create = create
    return client


def guard_tool(pc: Precedent, scope: ScopeSession | None = None) -> Callable:
    """Decorator for agent tools: scans the call's arguments as a tool command before running it.
    With ``scope``, the command must also fit the task's scope (raises ApprovalRequired for deletes etc.).

        session = pc.scope_session({"allow_paths": ["src/*"], "allow_verbs": ["read", "write", "execute"]})

        @guard_tool(pc, scope=session)
        def run_shell(command: str) -> str: ...
    """
    def decorator(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            payload = " ".join([*map(str, args), *(f"{k}={v}" for k, v in kwargs.items())])
            pc.guard(payload, mode="tool", where=f"tool call {fn.__name__}")
            if scope is not None:
                scope.enforce(payload, where=f"tool call {fn.__name__}")
            return fn(*args, **kwargs)
        return wrapper
    return decorator


__all__ = ["guard_openai", "guard_anthropic", "guard_tool"]
