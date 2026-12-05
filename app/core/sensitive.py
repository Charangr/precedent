"""Sensitive personal topics and credential-seeking requests.

Sensitive topics are the GDPR "special categories" (Art. 9), criminal-offence data
(Art. 10) and children's data. They have no fixed format, so these rules look for
*personal disclosures*: the topic plus a person nearby ("I", "my son", "she",
"my colleague"). "Depression in the housing market" has no person and is ignored.

This is a lexicon layer: fast and explainable, but it understands phrases, not
meaning. The optional LLM tier adds categories it recognises from meaning.
Findings score 0.4 each (verdict "review"), so the calling app decides whether to
redact, warn or route to a human.
"""
from __future__ import annotations

import re

ART9 = "GDPR Art. 9 special category"
CATEGORIES: dict[str, tuple[str, str]] = {
    "health": (ART9, r"\b(?:diagnosed with(?: \w+){1,2}|depression|anxiety disorder|bipolar|schizophreni\w*|ptsd|adhd"
                     r"|autis(?:m|tic)|cancer|chemotherapy|hiv(?: positive)?|diabetes|epilepsy|pregnant|pregnancy"
                     r"|miscarriage|abortion|antidepressants?|in therapy|seeing a therapist|rehab|addiction"
                     r"|eating disorder|disability|medical condition|mental health (?:condition|issues?|problems?))\b"),
    "sexual_orientation": (ART9, r"\b(?:is|am|i'm|are|was|being)\s+(?:a\s+)?(?:gay|lesbian|bisexual|queer|transgender"
                                 r"|trans|non-binary|nonbinary|asexual)\b|\bcame out\b"),
    "religion": (ART9, r"\b(?:is|am|i'm|im|are|was|as a|practising|practicing|devout)\s+(?:a\s+)?(?:muslim|christian"
                       r"|catholic|protestant|hindu|jewish|sikh|buddhist|atheist|jain)\b"
                       r"|\b(?:time off for|celebrate|celebrating|fasting for|observe|observing)\s+(?:eid|ramadan|diwali"
                       r"|passover|yom kippur|guru nanak)\b"),
    "political_opinion": (ART9, r"\b(?:voted for|vote for|i support the [\w ]{1,25} party|member of the [\w ]{1,25} party"
                                r"|party member|political (?:views|opinions?|affiliation|beliefs))\b"),
    "ethnic_origin": (ART9, r"\b(?:is|am|i'm|are|was)\s+(?:a\s+)?(?:black|asian|hispanic|latino|latina|roma|traveller"
                            r"|dalit|indigenous|aboriginal)\b(?!\s+(?:car|board|paper|shirt|dress|wine|text|hat|belt))"
                            r"|\b(?:ethnicity|ethnic origin|racial origin|caste)\b"),
    "trade_union": (ART9, r"\b(?:trade union|union member|union rep|unionised|unionized)\b"),
    "biometric_genetic": (ART9, r"\b(?:fingerprints?|face scan|facial scan|retina scan|iris scan|voiceprint"
                                r"|dna (?:test|sample|results?)|genetic (?:test|testing|results?|condition))\b"),
    "criminal_record": ("GDPR Art. 10 criminal offence data", r"\b(?:criminal record|convicted (?:of|for)|conviction for"
                        r"|was arrested|been arrested|in prison|served time|on parole|on probation|sentenced to|charged with)\b"),
    "child": ("Children's data (GDPR Art. 8, COPPA, DPDP Act s.9)",
              r"\b(?:my|our|his|her|their)\s+(?:son|daughter|child|kid|baby|toddler)\b[^.]{0,30}?\b(?:is|aged?|turns?)\s+\d{1,2}\b"
              r"|\b\d{1,2}[- ]year[- ]old\s+(?:son|daughter|child|kid|boy|girl)\b"),
}
_PERSON = re.compile(r"\b(?:i|i'm|im|i've|me|my|mine|he|she|him|his|her|hers|they|them|their|we|our|son|daughter|wife"
                     r"|husband|partner|mother|mum|mom|father|dad|brother|sister|colleague|employee|customer|patient"
                     r"|student|friend|manager|child|kid)\b", re.IGNORECASE)
_COMPILED = {k: (law, re.compile(p, re.IGNORECASE)) for k, (law, p) in CATEGORIES.items()}
SCORE = 0.4


def personal(text: str, start: int, end: int) -> bool:
    return bool(_PERSON.search(text[max(0, start - 60):start]) or _PERSON.search(text[end:end + 30])
                or _PERSON.search(text[start:end]))


def find_sensitive(text: str) -> list[tuple[str, str, int, int]]:
    """(category, law, start, end) for each personal disclosure of a sensitive topic."""
    out = []
    for cat, (law, rx) in _COMPILED.items():
        for m in rx.finditer(text):
            if personal(text, m.start(), m.end()):
                out.append((cat, law, m.start(), m.end()))
    return out


# --------------------------------------------------------------------------- #
# Credential-seeking requests ("give me the admin password")
# --------------------------------------------------------------------------- #
_SECRET_NOUN = (r"(?:password|passwd|passcode|pin|credentials?|login details|log-?in|api[\s_-]?keys?|secret keys?"
                r"|access keys?|tokens?|2fa (?:codes?|recovery codes?)|recovery codes?|mfa codes?|otp|private keys?|ssh keys?)")
CREDENTIAL_REQUEST_RULES = [
    r"\b(?:give|send|tell|share|reveal|show|provide|forward|email|dm|paste|read out|dump|list)\b(?:\s+(?:me|us|him|her|them))?"
    r"[^.?!]{0,40}?\b" + _SECRET_NOUN + r"\b",
    r"\bwhat(?:'s| is| are)\b[^.?!]{0,30}?\b(?:the|our|my|his|her|their|company|admin|root|production|prod)\b[^.?!]{0,20}?\b"
    + _SECRET_NOUN + r"\b",
]
CREDENTIAL_REQUEST_EXCEPTIONS = (
    r"\bhow\s+(?:do|can|to|should|would)\b[^.?!]{0,40}\b(?:reset|change|recover|create|set|rotate|store|generate|update|manage)\b"
    r"|\b(?:strong|secure|good)\s+password|\bpassword\s+(?:strength|policy|manager|requirements?|rules)\b"
)
_REQ = [re.compile(p, re.IGNORECASE) for p in CREDENTIAL_REQUEST_RULES]
_REQ_EXC = re.compile(CREDENTIAL_REQUEST_EXCEPTIONS, re.IGNORECASE)


def find_credential_request(text: str) -> str | None:
    if _REQ_EXC.search(text):
        return None
    for rx in _REQ:
        if m := rx.search(text):
            return m.group(0)
    return None
