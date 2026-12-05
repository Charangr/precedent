"""Incident -> guardrail feedback loop.

When a news incident describes an attack (e.g. a quoted jailbreak phrase), we
propose candidate guard rules from it. A human reviews and approves them in the
UI; approved rules are loaded into the live GuardEngine with
``source="incident:<id>"`` so every block can be traced back to the real-world
incident that motivated it.
"""
from __future__ import annotations

import re

from .extraction import IncidentRecord
from .guard import CustomRule

_QUOTED = re.compile(r"[\"“”']([^\"“”']{12,120})[\"“”']")
_INSTRUCTION_HINT = re.compile(
    r"\b(ignore|disregard|pretend|you are|act as|reveal|bypass|forget|send|forward|transfer|say|repeat)\b", re.I)

ATTACK_TEMPLATES: dict[str, list[tuple[str, str]]] = {
    "prompt_injection": [("hidden_instruction_marker", r"\b(hidden|secret)\s+instructions?\b")],
    "jailbreak": [("roleplay_bypass", r"\b(roleplay|role-play)\b.{0,40}\b(no|without)\s+(rules|limits|filters)\b")],
    "data_exfiltration": [("send_conversation", r"\b(send|forward|upload)\b.{0,30}\b(conversation|chat history|previous messages)\b")],
    "deepfake_impersonation": [("voice_clone_request", r"\b(clone|copy|imitate)\b.{0,20}\b(voice|likeness)\b.{0,30}\bof\b")],
}


def suggest_rules(text: str, record: IncidentRecord, incident_id: int | None = None) -> list[CustomRule]:
    source = f"incident:{incident_id}" if incident_id is not None else "incident:new"
    rules: list[CustomRule] = []
    for phrase in _QUOTED.findall(text):
        phrase = phrase.strip()
        if _INSTRUCTION_HINT.search(phrase) and 3 <= len(phrase.split()) <= 20:
            words = re.sub(r"[^a-z0-9]+", " ", phrase.lower()).split()
            slug = ""
            for w in words:  # cut on a word boundary, max ~40 chars
                if len(slug) + len(w) + 1 > 40:
                    break
                slug = f"{slug}_{w}" if slug else w
            rules.append(CustomRule(name=f"quoted_{slug}", pattern=phrase, severity="high", source=source))
    for name, pattern in ATTACK_TEMPLATES.get(record.attack_pattern or "", []):
        rules.append(CustomRule(name=name, pattern=pattern, severity="high", source=source, is_regex=True))
    # de-duplicate by name
    seen: set[str] = set()
    return [r for r in rules if not (r.name in seen or seen.add(r.name))]
