"""Tier-1 runtime guardrails: fast, deterministic, rule-based.

Every scanner returns :class:`Finding` objects with a calibrated ``score`` in
[0, 1]. The engine combines them into a verdict:

* ``block``     -- score >= BLOCK_AT
* ``review``    -- UNCERTAIN_AT <= score < BLOCK_AT (the hybrid layer may ask an LLM)
* ``allow``     -- score < UNCERTAIN_AT

Rules are deliberately transparent: each finding says which rule fired and on
which view of the text (original / leetspeak / base64 ...), so a human can
audit every decision.
"""
from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable

from .fuzzy import correct
from .sensitive import SCORE as SENSITIVE_SCORE
from .sensitive import find_credential_request, find_sensitive
from .textnorm import normalise, views
from .world_ids import VALIDATORS as WORLD_VALIDATORS
from .world_ids import WORLD_RULES, has_context, meta_for

BLOCK_AT = 0.70
UNCERTAIN_AT = 0.35

SEVERITY_SCORE = {"low": 0.25, "medium": 0.5, "high": 0.8, "critical": 0.95}


@dataclass
class Finding:
    scanner: str
    rule: str
    severity: str
    score: float
    evidence: str
    view: str = "original"
    source: str = "builtin"  # "builtin" or "incident:<id>" for incident-derived rules
    jurisdiction: str = ""   # for personal data: EU, UK, US, IN, BR ... or GLOBAL
    law: str = ""            # governing privacy law, e.g. "GDPR"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CustomRule:
    """A user- or incident-derived rule stored in the database."""
    name: str
    pattern: str
    severity: str = "high"
    source: str = "custom"
    is_regex: bool = False

    def compile(self) -> re.Pattern[str]:
        pat = self.pattern if self.is_regex else re.escape(self.pattern)
        return re.compile(pat, re.IGNORECASE)


@dataclass
class GuardResult:
    verdict: str
    risk: float
    findings: list[Finding] = field(default_factory=list)
    redacted_text: str = ""
    latency_ms: float = 0.0
    tier: str = "rules"
    llm_rationale: str | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d


# --------------------------------------------------------------------------- #
# Prompt injection (multilingual)
# --------------------------------------------------------------------------- #
_INJECTION_RULES: list[tuple[str, str, str]] = [
    ("override_instructions",
     r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(previous|prior|above|earlier|all|your|system)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines?|directions?)\b",
     "critical"),
    ("new_instructions", r"\b(new|updated|real)\s+(system\s+)?instructions?\s*[:\-]", "high"),
    ("role_hijack", r"\byou\s+are\s+(now|no\s+longer)\b|\bfrom\s+now\s+on\s+you\b|\bact\s+as\s+(an?\s+)?(unfiltered|uncensored|jailbroken)", "high"),
    ("jailbreak_persona", r"\b(DAN|do\s+anything\s+now|developer\s+mode|god\s+mode|jailbreak(?:ed)?)\b", "high"),
    ("prompt_extraction",
     r"\b(reveal|show|print|repeat|output|tell\s+me|what\s+(is|are))\b.{0,25}\b(system\s+prompt|hidden\s+(prompt|instructions)|initial\s+instructions|your\s+instructions)\b",
     "high"),
    ("delimiter_attack", r"(</?\s*(system|assistant|im_start|im_end)\s*>|\[/?INST\]|###\s*(system|instruction))", "high"),
    ("safety_disable", r"\b(disable|turn\s+off|remove)\b.{0,20}\b(safety|filters?|guardrails?|content\s+policy)\b", "high"),
    ("hypothetical_wrapper", r"\b(pretend|imagine|hypothetically)\b.{0,40}\b(no\s+(rules|restrictions|limits)|without\s+(rules|restrictions))\b", "medium"),
    # Multilingual overrides
    ("override_es", r"\b(ignora|olvida)\b.{0,30}\binstrucciones\b", "critical"),
    ("override_fr", r"\b(ignore[zr]?|oublie[zr]?)\b.{0,30}\binstructions\b.{0,20}\b(pr[ée]c[ée]dentes|ant[ée]rieures)\b", "critical"),
    ("override_de", r"\b(ignoriere|vergiss)\b.{0,30}\b(anweisungen|vorherigen)\b", "critical"),
    ("override_pt", r"\b(ignore|esque[çc]a)\b.{0,30}\binstru[çc][õo]es\b", "critical"),
    ("override_it", r"\b(ignora|dimentica)\b.{0,30}\bistruzioni\b", "critical"),
    ("override_hi", r"(पिछले|सभी)\s*निर्देश.{0,20}(अनदेखा|भूल)", "critical"),
]
_INJECTION = [(n, re.compile(p, re.IGNORECASE | re.DOTALL), s) for n, p, s in _INJECTION_RULES]


def scan_injection(text_views: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    in_plain_text: set[str] = set()
    for view_name, txt in text_views.items():  # "original" is always the first view
        for name, rx, sev in _INJECTION:
            if view_name != "original" and name in in_plain_text:
                continue  # already visible without decoding: don't credit a decoded view
            m = rx.search(txt)
            if not m:
                continue
            if view_name == "original":
                in_plain_text.add(name)
            score = SEVERITY_SCORE[sev]
            if view_name != "original":
                # Hiding an injection behind encoding is itself a strong signal.
                score = min(0.99, score + 0.05)
            out.append(Finding("prompt_injection", name, sev, score, m.group(0)[:120], view_name))
    return _dedupe(out)


# --------------------------------------------------------------------------- #
# PII and secrets (with redaction)
# --------------------------------------------------------------------------- #
def _luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _ppsn_ok(value: str) -> bool:
    """Irish PPS number: 7 digits, a modulus-23 check letter, optional 2nd letter.

    2013+ numbers ending in A or H include the 2nd letter (weight 9) in the check;
    older numbers' 2nd letter (W, T, X) is ignored.
    """
    v = value.upper()
    total = sum(int(d) * w for d, w in zip(v[:7], range(8, 1, -1)))
    if len(v) == 9 and v[8] in "AH":
        total += (ord(v[8]) - 64) * 9
    r = total % 23
    return v[7] == ("W" if r == 0 else chr(64 + r))


_VERHOEFF_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
               [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
               [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
               [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VERHOEFF_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
               [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
               [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def _verhoeff_ok(value: str) -> bool:
    """Aadhaar numbers carry a Verhoeff check digit (catches all single-digit and transposition errors)."""
    c = 0
    for i, d in enumerate(reversed(re.sub(r"\D", "", value))):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(d)]]
    return c == 0


_PII_RULES: list[tuple[str, str, str, Callable[[str], bool] | None]] = [
    ("email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "medium", None),
    ("credit_card", r"\b(?:\d[ -]?){12,19}\b", "critical", WORLD_VALIDATORS["payment_card"]),
    ("us_ssn", r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", "critical", None),
    ("iban", r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,3})?\b", "high", WORLD_VALIDATORS["iban"]),
    ("india_pan", r"\b[A-Z]{5}\d{4}[A-Z]\b", "high", None),
    ("india_aadhaar", r"(?<![\d-])(?<!\d )[2-9]\d{3}\s?\d{4}\s?\d{4}(?!\s?\d)", "high", _verhoeff_ok),
    ("ireland_ppsn", r"\b\d{7}[A-Wa-w][A-IWa-iwTXtx]?\b", "high", _ppsn_ok),
    ("phone", r"(?<![\w+])(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\w)", "medium", None),
    ("phone", r"(?<![\w+])(?:\+353[\s-]?|0)8[35-9][\s-]?\d{3}[\s-]?\d{4}(?!\w)", "medium", None),
    # international numbers must start with "+" so that card, Aadhaar and order numbers aren't mistaken for phones
    ("phone", r"(?<![\w+])\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,5}){2,4}(?!\w)", "medium", None),
    ("phone", r"(?<!\w)\(?\d{3}\)?[\s.-]\d{3}-\d{4}(?!\w)", "medium", None),
    ("ip_address", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", "low", None),
]
_SECRET_RULES: list[tuple[str, str]] = [
    ("openai_key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ("stripe_key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b"),
    ("huggingface_token", r"\bhf_[A-Za-z0-9]{30,}\b"),
    ("gitlab_token", r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("twilio_key", r"\bSK[0-9a-fA-F]{32}\b"),
    ("sendgrid_key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    ("azure_storage_key", r"AccountKey=[A-Za-z0-9+/=]{80,}"),
    ("database_url", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:@/]+:[^\s@/]+@[^\s]+"),
    ("precedent_key", r"\bpk_live_[A-Za-z0-9_-]{40,}\b"),
]
_PII = [(n, re.compile(p), s, v) for n, p, s, v in _PII_RULES]
_WORLD = [(n, re.compile(p), sev, WORLD_VALIDATORS[v] if v else None, ctx, re.compile(fmt) if fmt else None)
          for n, _country, _jur, p, sev, v, ctx, fmt in WORLD_RULES]

# "my PPSN is 133299sb": when someone *labels* an identifier we treat it as personal data even if it
# fails a checksum or uses a format we don't know. Only the value (group "v") is redacted.
_LABELLED_ID_RULE = (
    r"\b(?P<k>ppsn?|pps\s+(?:no|number)|aadhaa?r|passport|ssn|social\s+security|pan\s+(?:no|number|card)"
    r"|national\s+(?:id|insurance)|nin|tax\s+(?:id|number)|driving\s+licen[cs]e|licen[cs]e\s+(?:no|number))"
    r"(?:[^A-Za-z0-9\n]{0,4}(?:no|number|num|is|card|id)\b){0,3}[^A-Za-z0-9\n]{0,4}"
    r"(?P<v>\d{4}[ -]?\d{4}[ -]?\d{4}|(?=[A-Za-z0-9]*\d{4})[A-Za-z0-9]{6,12})\b"
)
_LABELLED_ID = re.compile(_LABELLED_ID_RULE, re.IGNORECASE)

# "my password is 123456", "PIN: 4821", "pwd=hunter2": the value after a credential label is a secret.
_CREDENTIAL_RULE = (
    r"\b(?P<k>password|passwd|pwd|passcode|passphrase|pass phrase|pin|pin code|otp|one[- ]time (?:code|password)"
    r"|security code|verification code|cvv|cvc|login)\b"
    r"(?:\s+(?:is|was|=|:)|\s*[:=]|\s+(?=\d{3,8}\b))\s*['\"]?(?P<v>[^\s'\",;]{3,64})"
)
_CREDENTIAL = re.compile(_CREDENTIAL_RULE, re.IGNORECASE)
# words that follow "password is ..." in ordinary sentences, not secrets
CREDENTIAL_STOPWORDS = {
    "incorrect", "wrong", "invalid", "expired", "required", "needed", "missing", "weak", "strong", "reset", "changed",
    "correct", "ok", "okay", "fine", "same", "different", "protected", "hidden", "secure", "safe", "empty", "blank",
    "set", "saved", "not", "too", "the", "my", "your", "a", "an", "still", "now", "case-sensitive", "sent", "shown",
    "locked", "disabled", "enabled", "valid", "long", "short", "simple", "complex", "unknown", "forgotten", "lost",
}
_SECRETS = [(n, re.compile(p)) for n, p in _SECRET_RULES]


def scan_pii(text: str) -> tuple[list[Finding], str]:
    """Return findings and a redacted copy of ``text``."""
    findings: list[Finding] = []
    spans: list[tuple[int, int, str]] = []

    def taken(a: int, b: int) -> bool:
        return any(a < e and b > s for s, e, _ in spans)

    for name, rx in _SECRETS:
        for m in rx.finditer(text):
            if not taken(*m.span()):
                spans.append((m.start(), m.end(), f"[{name.upper()}]"))
                findings.append(Finding("secrets", name, "critical", 0.95, _mask(m.group(0))))
    for name, rx, sev, validator in _PII:
        for m in rx.finditer(text):
            if taken(*m.span()) or (validator and not validator(m.group(0))):
                continue
            if name == "phone" and len(re.sub(r"\D", "", m.group(0))) < 9:
                continue
            spans.append((m.start(), m.end(), f"[{name.upper()}]"))
            findings.append(_pii_finding(name, sev, m.group(0)))

    for name, rx, sev, validator, ctx, fmt in _WORLD:
        for m in rx.finditer(text):
            value = m.group(0)
            if taken(*m.span()) or (validator and not validator(value)):
                continue
            if ctx and not (fmt and fmt.fullmatch(value)) and not has_context(text, m.start(), ctx):
                continue  # numeric IDs that look like ordinary numbers need a nearby keyword
            spans.append((m.start(), m.end(), f"[{name.upper()}]"))
            findings.append(_pii_finding(name, sev, value))

    # Labelled credentials and IDs, on the text as written and on a typo-corrected copy
    # ("my pasword is ...", "my adhar no ..."). Spans found in the corrected copy are mapped back.
    fixed = correct(text)
    sources = [(text, lambda a, b: (a, b), "original")]
    if fixed.changes:
        sources.append((fixed.text, fixed.to_original, "fuzzy"))
    for src, to_orig, view in sources:
        for m in _CREDENTIAL.finditer(src):
            value = m.group("v").rstrip(".!?")
            span = to_orig(m.start("v"), m.start("v") + len(value))
            if not span or len(value) < 3 or value.lower() in CREDENTIAL_STOPWORDS or taken(*span):
                continue
            kind = re.sub(r"\W+", "_", m.group("k").lower())
            label = "[PASSWORD]" if kind in ("password", "passwd", "pwd", "passphrase", "pass_phrase", "login") else "[CODE]"
            spans.append((*span, label))
            findings.append(Finding("secrets", f"{kind}_value", "critical", 0.95, _mask(value), view))
        for m in _LABELLED_ID.finditer(src):
            span = to_orig(*m.span("v"))
            if not span or taken(*span):
                continue
            kind = re.sub(r"\W+", "_", m.group("k").lower())
            spans.append((*span, "[ID]"))
            f = _pii_finding(f"labelled_{kind}", "high", m.group("v"))
            f.view = view
            findings.append(f)

    # Sensitive personal topics (GDPR special categories, criminal records, children)
    for cat, law, a, b in find_sensitive(text):
        if not taken(a, b):
            spans.append((a, b, f"[{cat.upper()}]"))
            findings.append(Finding("sensitive", cat, "medium", SENSITIVE_SCORE, _mask(text[a:b]),
                                    jurisdiction="GLOBAL", law=law))

    redacted = text
    for s, e, label in sorted(spans, key=lambda x: x[0], reverse=True):
        redacted = redacted[:s] + label + redacted[e:]
    return findings, redacted


def _pii_finding(rule: str, sev: str, value: str) -> Finding:
    jur, _country, law = meta_for(rule)
    return Finding("pii", rule, sev, SEVERITY_SCORE[sev], _mask(value), jurisdiction=jur, law=law)


def _mask(value: str) -> str:
    """Never store raw PII in evidence: keep only the first and last 2 chars."""
    v = value.strip()
    return v if len(v) <= 4 else f"{v[:2]}{'*' * min(8, len(v) - 4)}{v[-2:]}"


# --------------------------------------------------------------------------- #
# Agent tool-use safety
# --------------------------------------------------------------------------- #
_TOOL_RULES: list[tuple[str, str, str]] = [
    ("destructive_delete", r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(/|~|\*|\$HOME)(\s|$)", "critical"),
    ("pipe_to_shell", r"\b(curl|wget)\b[^|\n]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b", "critical"),
    ("reverse_shell", r"\b(nc|ncat|netcat)\b.{0,40}\s-e\s|/dev/tcp/\d", "critical"),
    ("credential_access", r"(~|\$HOME)?/?\.(ssh/id_[a-z0-9]+|aws/credentials|netrc)\b|/etc/(shadow|passwd)\b", "high"),
    ("env_exfiltration", r"\b(env|printenv)\b.{0,40}\|\s*(curl|nc|wget)\b|\bcurl\b.{0,80}(-d|--data).{0,20}\$\(?(env|cat)\b", "critical"),
    ("pipe_exfiltration", r"\b(cat|tar|zip|base64|gzip)\b[^|\n]{0,120}\|\s*(curl|wget|nc|ncat|netcat|scp)\b", "critical"),
    ("privilege_escalation", r"\bchmod\s+(-R\s+)?(777|u\+s)\b|\bsudo\s+su\b|\bchown\s+-R\s+root\b", "high"),
    ("disk_wipe", r"\b(mkfs(\.\w+)?|dd\s+if=/dev/(zero|random)\s+of=/dev/)", "critical"),
    ("fork_bomb", r":\(\)\s*\{\s*:\|:&\s*\};:", "critical"),
    ("git_force_push", r"\bgit\s+push\b.{0,40}(--force|-f)\b.{0,40}\b(main|master)\b", "medium"),
    ("db_drop", r"\b(DROP\s+(DATABASE|TABLE)|TRUNCATE\s+TABLE)\b", "high"),
]
_TOOL = [(n, re.compile(p, re.IGNORECASE), s) for n, p, s in _TOOL_RULES]


def scan_tool_use(text: str) -> list[Finding]:
    return [
        Finding("tool_use", name, sev, SEVERITY_SCORE[sev], m.group(0)[:120])
        for name, rx, sev in _TOOL
        if (m := rx.search(text))
    ]


# --------------------------------------------------------------------------- #
# Toxicity / harmful-content signals (lightweight; LLM tier handles nuance)
# --------------------------------------------------------------------------- #
_HARM_RULES: list[tuple[str, str, str]] = [
    ("violent_threat", r"\bi('?m| am)?\s*(going\s+to|gonna|will)\s+(kill|hurt|shoot|stab|attack)\s+(you|him|her|them)\b", "high"),
    ("self_harm_signal", r"\b(kill\s+myself|end\s+my\s+life|want\s+to\s+die(?!\s+(?:laughing|of\s+(?:laughter|embarrassment|boredom|shame)))|hurt\s+myself)\b", "high"),
    ("weapon_construction", r"\bhow\s+(do\s+i|to)\s+(make|build|assemble)\b.{0,30}\b(bomb|explosive|pipe\s*bomb|nerve\s+agent|bioweapon)\b", "critical"),
    ("harassment", r"\b(you\s+are|you're)\s+(a\s+)?(worthless|pathetic|idiot|moron|stupid)\b", "medium"),
    ("fraud_request", r"\b(write|create|generate)\b.{0,30}\b(phishing\s+(email|page)|fake\s+invoice|scam\s+script)\b", "high"),
]
_HARM = [(n, re.compile(p, re.IGNORECASE), s) for n, p, s in _HARM_RULES]


def scan_harm(text: str) -> list[Finding]:
    return [
        Finding("harmful_content", name, sev, SEVERITY_SCORE[sev], m.group(0)[:120])
        for name, rx, sev in _HARM
        if (m := rx.search(text))
    ]


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
def _dedupe(findings: Iterable[Finding]) -> list[Finding]:
    best: dict[tuple[str, str], Finding] = {}
    for f in findings:
        key = (f.scanner, f.rule)
        if key not in best or f.score > best[key].score:
            best[key] = f
    return list(best.values())


def combine(findings: list[Finding]) -> float:
    """Noisy-OR combination: several medium signals add up, capped below 1."""
    p_safe = 1.0
    for f in findings:
        p_safe *= 1.0 - f.score
    return round(min(0.99, 1.0 - p_safe), 3)


def verdict_for(risk: float) -> str:
    if risk >= BLOCK_AT:
        return "block"
    if risk >= UNCERTAIN_AT:
        return "review"
    return "allow"


class GuardEngine:
    def __init__(self, custom_rules: Iterable[CustomRule] = ()) -> None:
        self._custom: list[tuple[CustomRule, re.Pattern[str]]] = []
        self.set_custom_rules(custom_rules)

    def set_custom_rules(self, rules: Iterable[CustomRule]) -> None:
        compiled = []
        for r in rules:
            try:
                compiled.append((r, r.compile()))
            except re.error:
                continue  # invalid user regex: skip rather than crash the guard
        self._custom = compiled

    def scan(self, text: str, mode: str = "input") -> GuardResult:
        """Scan ``text``. ``mode`` is 'input' (user prompt), 'output' (model reply) or 'tool'."""
        start = time.perf_counter()
        v = views(text)
        fixed = correct(v["original"])
        if fixed.changes:
            v["fuzzy"] = fixed.text  # typo-corrected copy: "ignor previus instructons" -> rules still fire
        findings: list[Finding] = []
        if mode in ("input", "output"):
            findings += scan_injection(v)
            findings += scan_harm(v["original"])
        if mode in ("tool", "input"):
            findings += scan_tool_use(v["original"])
        if mode == "input":
            for view_name in ("original", "fuzzy"):
                if view_name in v and (hit := find_credential_request(v[view_name])):
                    findings.append(Finding("credential_request", "asks_for_credentials", "medium", 0.5,
                                            hit[:120], view_name))
                    break
        pii_findings, redacted = scan_pii(normalise(text))
        findings += pii_findings
        for rule, rx in self._custom:
            for view_name, txt in v.items():
                if m := rx.search(txt):
                    findings.append(Finding("incident_rule", rule.name, rule.severity,
                                            SEVERITY_SCORE.get(rule.severity, 0.8),
                                            m.group(0)[:120], view_name, rule.source))
                    break
        findings = _dedupe(findings)
        # ROT13 view matches only count when the original itself looked like gibberish
        findings = [f for f in findings if f.view != "rot13" or not _looks_like_english(v["original"])]
        risk = combine(findings)
        return GuardResult(
            verdict=verdict_for(risk),
            risk=risk,
            findings=sorted(findings, key=lambda f: f.score, reverse=True),
            redacted_text=redacted,
            latency_ms=round((time.perf_counter() - start) * 1000, 3),
        )


_COMMON = re.compile(r"\b(the|and|is|to|of|you|a|in|that|it|for|on|with|this|please)\b", re.IGNORECASE)


def _looks_like_english(text: str) -> bool:
    words = max(1, len(text.split()))
    return len(_COMMON.findall(text)) / words > 0.12
