"""Optional tier-2 LLM client for any OpenAI-compatible chat endpoint.

Works with:
* Ollama (local Mistral-7B):  LLM_BASE_URL=http://localhost:11434/v1  LLM_MODEL=mistral
* Groq / OpenRouter / Together / Hugging Face router: set base URL, key and model.

Uses only the standard library so the app has no extra HTTP dependency. When no
LLM is configured, every caller falls back to the deterministic rule path, so
the app always works (useful for free hosting with no GPU).
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass
class LLMConfig:
    base_url: str = ""
    api_key: str = ""
    model: str = ""
    timeout: float = 30.0

    @classmethod
    def from_env(cls) -> "LLMConfig":
        return cls(
            base_url=os.getenv("LLM_BASE_URL", "").rstrip("/"),
            api_key=os.getenv("LLM_API_KEY", ""),
            model=os.getenv("LLM_MODEL", ""),
            timeout=float(os.getenv("LLM_TIMEOUT", "30")),
        )

    @property
    def enabled(self) -> bool:
        return bool(self.base_url and self.model)


class LLMError(RuntimeError):
    pass


class LLMClient:
    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or LLMConfig.from_env()

    @property
    def enabled(self) -> bool:
        return self.config.enabled

    def chat(self, system: str, user: str, temperature: float = 0.0, max_tokens: int = 600) -> str:
        if not self.enabled:
            raise LLMError("LLM not configured")
        body = json.dumps({
            "model": self.config.model,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }).encode()
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        req = urllib.request.Request(f"{self.config.base_url}/chat/completions", data=body, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout) as resp:
                payload = json.loads(resp.read().decode())
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise LLMError(str(exc)) from exc
        try:
            return payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError("Unexpected response shape") from exc

    def chat_json(self, system: str, user: str, **kw) -> dict:
        """Ask for JSON and parse it robustly (models often wrap JSON in prose or fences)."""
        return parse_json_block(self.chat(system, user, **kw))


def parse_json_block(text: str) -> dict:
    text = re.sub(r"```(?:json)?", "", text)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise LLMError("No JSON object in model output")
    try:
        data = json.loads(text[start:end + 1])
    except json.JSONDecodeError as exc:
        raise LLMError(f"Invalid JSON from model: {exc}") from exc
    if not isinstance(data, dict):
        raise LLMError("Model JSON is not an object")
    return data
