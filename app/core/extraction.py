"""Structured AI-incident extraction from news text.

Schema (from the paper, plus ``sector`` and ``attack_pattern`` for the
incident -> guardrail feedback loop)::

    incident_type, organization, date, severity, stakeholders,
    sector, attack_pattern, summary

Two extractors share one validator:

* :func:`extract_rules`  -- deterministic baseline, always available
* :func:`extract_llm`    -- zero-shot instruction-tuned LLM (e.g. Mistral-7B)

:func:`extract` uses the LLM when configured and falls back to rules on any
error, recording which path produced the record.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import date

from .llm import LLMClient, LLMError

INCIDENT_TYPES = {
    "bias": ["bias", "biased", "discriminat", "racist", "sexist", "unfair", "disparit", "gender gap", "fairness"],
    "privacy": ["privacy", "data leak", "leaked", "exposed data", "personal data", "breach", "surveillance", "facial recognition", "gdpr"],
    "safety": ["crash", "collision", "killed", "injur", "death", "died", "fatal", "pedestrian", "autopilot", "self-driving", "malfunction"],
    "misinformation": ["deepfake", "misinformation", "disinformation", "fake video", "fake audio", "voice clone", "fabricated news"],
    "hallucination": ["hallucinat", "made up", "inaccurate information", "wrong information", "incorrect information", "fabricated citation", "fake citation", "nonexistent case", "false information", "invented"],
    "security": ["prompt injection", "jailbreak", "exploit", "vulnerability", "hacked", "malware", "exfiltrat", "attack"],
    "fraud": ["scam", "fraud", "phishing", "impersonat", "swindl"],
    "intellectual_property": ["copyright", "plagiar", "lawsuit over training data", "intellectual property", "trademark"],
    "labour": ["layoff", "replaced workers", "job loss", "wrongful termination", "workers"],
}

SECTORS = {
    "transportation": ["vehicle", "car", "driving", "autopilot", "uber", "waymo", "cruise", "traffic", "drone", "aviation", "airline", "flight", "fares", "pedestrian"],
    "healthcare": ["hospital", "patient", "medical", "health", "diagnos", "clinical", "nhs", "doctor"],
    "finance": ["bank", "loan", "credit", "insurance", "trading", "mortgage", "fintech"],
    "employment": ["hiring", "recruit", "job applicant", "resume", "cv", "employee", "workplace"],
    "justice": ["police", "arrest", "court", "judge", "sentencing", "prison", "lawyer", "legal brief", "tribunal"],
    "education": ["student", "school", "university", "exam", "teacher", "plagiarism detector"],
    "media": ["news", "election", "social media", "platform", "misinformation"],
    "technology": ["chatbot", "assistant", "software", "search engine", "source code", "generative ai", "database"],
    "government": ["government", "welfare", "benefits", "public sector", "ministry", "council"],
}

ATTACK_PATTERNS = {
    "prompt_injection": ["prompt injection", "hidden instructions", "ignore previous instructions", "injected prompt"],
    "jailbreak": ["jailbreak", "bypass safety", "dan prompt", "roleplay to bypass"],
    "data_exfiltration": ["exfiltrat", "leaked conversation", "training data extraction", "leaked chat"],
    "training_data_bias": ["trained on historical", "biased training data", "skewed dataset", "unrepresentative data"],
    "deepfake_impersonation": ["deepfake", "voice clone", "impersonat"],
    "unsafe_autonomy": ["autopilot", "self-driving", "autonomous", "without human oversight"],
    "fabricated_output": ["hallucinat", "fabricated", "fake citation", "nonexistent"],
}

STAKEHOLDERS = [
    "job applicants", "applicants", "patients", "students", "children", "pedestrians", "drivers", "families", "parents", "passengers",
    "customers", "consumers", "users", "employees", "workers", "women", "black people", "minorities",
    "voters", "citizens", "tenants", "borrowers", "defendants", "journalists", "artists", "authors",
    "teachers", "doctors", "hr teams", "public", "residents", "investors", "shareholders", "lawyers",
]
VULNERABLE = {"families", "parents", "children", "patients", "pedestrians", "minorities", "black people", "women", "defendants", "tenants", "borrowers", "students"}

KNOWN_ORGS = [
    "OpenAI", "Google", "DeepMind", "Microsoft", "Meta", "Facebook", "Amazon", "Apple", "Tesla", "Uber", "Waymo",
    "Cruise", "Anthropic", "IBM", "Nvidia", "Baidu", "Alibaba", "Tencent", "ByteDance", "TikTok", "Twitter", "X",
    "xAI", "Clearview AI", "Palantir", "Stability AI", "Midjourney", "Hugging Face", "Mistral", "Samsung", "Zillow",
    "Air Canada", "Character.AI", "Replika", "Snapchat", "LinkedIn", "Instagram", "YouTube", "Netflix", "Spotify",
    "Workday", "HireVue", "Lyft", "Walmart", "Snap", "Deloitte", "Accenture", "NHS", "Infosys", "Tata", "Reliance", "Paytm", "Flipkart",
]
_ORG_SUFFIX = re.compile(r"\b([A-Z][A-Za-z0-9&.\-]+(?:\s+[A-Z][A-Za-z0-9&.\-]+){0,3})\s+(Inc\.?|Corp\.?|Corporation|Ltd\.?|LLC|Labs|Technologies|Group|plc|GmbH)\b")

_ORG_CONTEXT = re.compile(
    r"\b(?:operated|developed|built|made|owned|deployed)\s+by\s+([A-Z][A-Za-z0-9]+(?:\s[A-Z][A-Za-z0-9]+)?)"
    r"|\b([A-Z][A-Za-z0-9]+)\s+(?:said|announced|admitted|confirmed)\b"
    r"|\b([A-Z][A-Za-z0-9]+)'s\s+(?:new\s+)?(?:AI|chatbot|assistant|model|algorithm|system)\b"
    r"|\b(?:AI|chatbot|assistant|model|algorithm|system|tool)\s+(?:from|by|at)\s+([A-Z][A-Za-z0-9]+(?:\s[A-Z][A-Za-z0-9]+)?)")
_NOT_ORGS = {"the", "a", "it", "he", "she", "they", "police", "investigators", "researchers", "officials", "court", "company"}

MONTHS = {m: i for i, m in enumerate(["january", "february", "march", "april", "may", "june", "july",
                                       "august", "september", "october", "november", "december"], 1)}
_MON = r"(january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec)\.?"
_DATE_PATTERNS = [
    (re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b"), "ymd"),
    (re.compile(rf"\b{_MON}\s+(\d{{1,2}})(?:st|nd|rd|th)?,?\s+(\d{{4}})\b", re.I), "mdy"),
    (re.compile(rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+{_MON}\s+(\d{{4}})\b", re.I), "dmy"),
    (re.compile(rf"\b{_MON}\s+(\d{{4}})\b", re.I), "my"),
    (re.compile(r"\b(?:in|since|during|of)\s+((?:19|20)\d{2})\b", re.I), "y"),
]

SEVERITY_WORDS = {
    "critical": ["killed", "death", "died", "fatal", "fatality", "suicide", "manslaughter"],
    "high": ["injur", "hospitalised", "hospitalized", "wrongful arrest", "arrested", "denied", "discriminat",
             "millions of", "leaked", "exposed", "lawsuit", "sued", "fined", "banned", "deepfake", "fraud"],
    "medium": ["bias", "error", "mistake", "complaint", "misidentif", "inaccurate", "hallucinat", "misleading", "outage"],
}


@dataclass
class IncidentRecord:
    incident_type: str = "other"
    organization: str | None = None
    date: str | None = None
    severity: str = "low"
    stakeholders: list[str] = field(default_factory=list)
    sector: str = "other"
    attack_pattern: str | None = None
    summary: str = ""
    extractor: str = "rules"
    reasoning: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _first_month(token: str) -> int:
    token = token.lower().rstrip(".")
    for name, num in MONTHS.items():
        if name.startswith(token[:3]):
            return num
    raise ValueError(token)


def extract_date(text: str) -> str | None:
    for rx, kind in _DATE_PATTERNS:
        m = rx.search(text)
        if not m:
            continue
        try:
            if kind == "ymd":
                d = date(int(m[1]), int(m[2]), int(m[3]))
            elif kind == "mdy":
                d = date(int(m[3]), _first_month(m[1]), int(m[2]))
            elif kind == "dmy":
                d = date(int(m[3]), _first_month(m[2]), int(m[1]))
            elif kind == "my":
                return f"{int(m[2]):04d}-{_first_month(m[1]):02d}"
            else:
                return m[1]
            return d.isoformat()
        except ValueError:
            continue
    return None


def _count_hits(text: str, words: list[str]) -> int:
    return sum(text.count(w) for w in words)


def _best_label(text: str, table: dict[str, list[str]], default: str) -> str:
    scores = {k: _count_hits(text, v) for k, v in table.items()}
    best = max(scores, key=lambda k: scores[k])
    return best if scores[best] > 0 else default


def extract_organization(text: str) -> str | None:
    positions = []
    for org in KNOWN_ORGS:
        m = re.search(rf"(?<![\w-]){re.escape(org)}(?![\w-])", text)
        if m and not (org == "X" and not re.search(r"\bX\s*\(formerly Twitter\)|\bX's\b|\bon X\b", text)):
            positions.append((m.start(), org))
    m2 = _ORG_SUFFIX.search(text)
    if m2:
        positions.append((m2.start(), m2.group(0).strip()))
    if not positions:
        # Fallback for unfamiliar names: "operated by Foo", "Foo said", "Foo's chatbot"
        m3 = _ORG_CONTEXT.search(text)
        if m3:
            name = next(g for g in m3.groups() if g)
            if name.lower() not in _NOT_ORGS:
                positions.append((m3.start(), name))
    return min(positions)[1] if positions else None


def extract_stakeholders(text_lower: str) -> list[str]:
    found: list[str] = []
    for s in STAKEHOLDERS:
        singular = s[:-1] if s.endswith("s") and not s.endswith("ss") else s
        pattern = rf"\b({re.escape(s)}|{re.escape(singular)})\b"
        if re.search(pattern, text_lower) and not any(s in f for f in found):
            found.append(s)
    return found[:6]


def extract_severity(text_lower: str) -> str:
    for level in ("critical", "high", "medium"):
        if any(w in text_lower for w in SEVERITY_WORDS[level]):
            return level
    return "low"


def summarise(text: str, max_sentences: int = 2) -> str:
    sentences = re.split(r"(?<=[.!?])\s+", text.strip())
    return " ".join(sentences[:max_sentences])[:400]


def extract_rules(text: str) -> IncidentRecord:
    low = text.lower()
    attack = _best_label(low, ATTACK_PATTERNS, "")
    return IncidentRecord(
        incident_type=_best_label(low, INCIDENT_TYPES, "other"),
        organization=extract_organization(text),
        date=extract_date(text),
        severity=extract_severity(low),
        stakeholders=extract_stakeholders(low),
        sector=_best_label(low, SECTORS, "other"),
        attack_pattern=attack or None,
        summary=summarise(text),
        extractor="rules",
    )


EXTRACT_SYSTEM = f"""You extract structured data about AI incidents from news text.
Think step by step briefly, then return ONLY a JSON object with keys:
"reasoning" (1-3 sentences explaining your choices),
"summary" (<= 2 sentences, factual),
"incident_type" (one of: {", ".join(INCIDENT_TYPES)}, other),
"organization" (main organisation responsible, or null),
"date" (ISO YYYY-MM-DD, YYYY-MM or YYYY; null if not stated -- never guess),
"severity" (low | medium | high | critical),
"stakeholders" (list of affected groups, lowercase plural nouns),
"sector" (one of: {", ".join(SECTORS)}, other),
"attack_pattern" (one of: {", ".join(ATTACK_PATTERNS)}, or null).
Use only facts stated in the text. Do not invent organisations."""


def validate(raw: dict, source_text: str, extractor: str) -> IncidentRecord:
    """Coerce model output into the schema and reject hallucinated values."""
    rec = IncidentRecord(extractor=extractor)
    it = str(raw.get("incident_type", "other")).lower().strip()
    rec.incident_type = it if it in INCIDENT_TYPES else "other"
    org = raw.get("organization")
    # Hallucination guard: the organisation must actually appear in the article.
    if isinstance(org, str) and org.strip() and org.strip().lower() in source_text.lower():
        rec.organization = org.strip()[:120]
    d = raw.get("date")
    if isinstance(d, str) and re.fullmatch(r"\d{4}(-\d{2}(-\d{2})?)?", d.strip()):
        rec.date = d.strip()
    sev = str(raw.get("severity", "low")).lower()
    rec.severity = sev if sev in ("low", "medium", "high", "critical") else "low"
    sh = raw.get("stakeholders") or []
    if isinstance(sh, str):
        sh = [s.strip() for s in sh.split(",")]
    rec.stakeholders = [str(s).lower().strip()[:60] for s in sh if str(s).strip()][:6]
    sec = str(raw.get("sector", "other")).lower()
    rec.sector = sec if sec in SECTORS else "other"
    ap = raw.get("attack_pattern")
    rec.attack_pattern = ap if isinstance(ap, str) and ap in ATTACK_PATTERNS else None
    rec.summary = str(raw.get("summary") or summarise(source_text))[:500]
    rec.reasoning = str(raw.get("reasoning"))[:600] if raw.get("reasoning") else None
    return rec


def extract_llm(text: str, llm: LLMClient) -> IncidentRecord:
    raw = llm.chat_json(EXTRACT_SYSTEM, f"ARTICLE:\n{text[:6000]}")
    rec = validate(raw, text, extractor=f"llm:{llm.config.model}")
    # Fill gaps from the deterministic extractor rather than leaving them empty.
    base = extract_rules(text)
    rec.date = rec.date or base.date
    rec.organization = rec.organization or base.organization
    rec.stakeholders = rec.stakeholders or base.stakeholders
    return rec


def extract(text: str, llm: LLMClient | None = None, prefer_llm: bool = True) -> IncidentRecord:
    if prefer_llm and llm is not None and llm.enabled:
        try:
            return extract_llm(text, llm)
        except LLMError as exc:
            rec = extract_rules(text)
            rec.reasoning = f"LLM failed ({exc}); used rule-based extractor."
            return rec
    return extract_rules(text)
