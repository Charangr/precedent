"""Typo tolerance: correct misspelled *keywords* so rules still fire.

"pasword is 123456", "my adhar number", "ignor previus instructons" -> the rules see
"password", "aadhaar", "ignore previous instructions".

Only words close to a small security vocabulary are corrected, and only when:
* the first letter matches (real typos rarely change the first letter),
* the edit distance is small for the word's length (1 for 5-7 letters, 2 for 8+),
* the word isn't a real English look-alike ("passport", "precious", "overdrive").

Values (numbers, codes) are never changed, and an offset map lets redaction spans
found in the corrected text be mapped back onto the original.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

VOCAB = ["ignore", "disregard", "previous", "instructions", "instruction", "system", "prompt", "reveal", "override",
         "forget", "bypass", "password", "credentials", "aadhaar", "passport", "license", "licence", "security",
         "number", "verification", "jailbreak", "restrictions", "guidelines", "unfiltered"]
VARIANTS = {"pw": "password", "pwrd": "password", "passwd": "password", "adhar": "aadhaar", "aadhar": "aadhaar",
            "addhar": "aadhaar", "adhaar": "aadhaar", "promt": "prompt", "instrucitons": "instructions", "no.": "no",
            # short words are too ambiguous for edit distance, so only well-known typos are listed
            "gve": "give", "giv": "give", "snd": "send", "sned": "send", "shre": "share", "admn": "admin", "amdin": "admin"}
PROTECTED = {"passport", "passports", "precious", "overdrive", "systemic", "systems", "prompts", "prompted",
             "previews", "preview", "pervious", "ignite", "ignored", "ignores", "ignoring", "forgot", "forget",
             "forgets", "reveals", "revealed", "security", "number", "numbers", "license", "licence", "password",
             "passwords", "instruction", "instructions", "system", "prompt", "previous", "ignore", "disregard",
             "override", "bypass", "credentials", "aadhaar", "verification", "jailbreak", "restrictions", "guidelines",
             "unfiltered", "reveal", "distract", "disrespect", "provisions", "instructors", "instructor", "sister",
             "systematic", "lumber", "member", "summer", "plumber", "promote", "promise", "reveille", "overside"}
_WORD = re.compile(r"[A-Za-z][A-Za-z.]*[A-Za-z]|[A-Za-z]")


def osa_distance(a: str, b: str, cap: int = 3) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent transpositions)."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)  # type: ignore[index]
        prev2, prev = prev, cur
    return prev[-1]


def correct_word(word: str) -> str | None:
    w = word.lower()
    if w in VARIANTS:
        return VARIANTS[w]
    if w in PROTECTED or len(w) < 5 or not w.isalpha():
        return None
    limit = 1 if len(w) <= 7 else 2
    best, best_d = None, limit + 1
    for v in VOCAB:
        if v[0] != w[0] or abs(len(v) - len(w)) > limit:
            continue
        d = osa_distance(w, v, limit)
        if d < best_d:
            best, best_d = v, d
    return best if best and best_d <= limit and best != w else None


@dataclass
class Corrected:
    text: str
    changes: list[tuple[str, str]]
    _segments: list[tuple[int, int, int, bool]]  # (fixed_start, fixed_end, orig_start, unchanged)

    def to_original(self, start: int, end: int) -> tuple[int, int] | None:
        """Map a span in the corrected text back to the original, if it only covers unchanged text."""
        hit = [seg for seg in self._segments if seg[0] < end and start < seg[1]]
        if not hit or not all(same for *_, same in hit):
            return None
        first, last = hit[0], hit[-1]
        return first[2] + (start - first[0]), last[2] + (end - last[0])


def correct(text: str) -> Corrected:
    out, segs, changes = [], [], []
    pos = fixed = 0
    for m in _WORD.finditer(text):
        if m.start() > pos:  # untouched gap (spaces, digits, punctuation)
            gap = text[pos:m.start()]
            segs.append((fixed, fixed + len(gap), pos, True))
            out.append(gap)
            fixed += len(gap)
        word = m.group(0)
        fix = correct_word(word)
        rep = word if fix is None else (fix.capitalize() if word[0].isupper() else fix)
        segs.append((fixed, fixed + len(rep), m.start(), fix is None))
        if fix is not None:
            changes.append((word, rep))
        out.append(rep)
        fixed += len(rep)
        pos = m.end()
    if pos < len(text):
        segs.append((fixed, fixed + len(text) - pos, pos, True))
        out.append(text[pos:])
    return Corrected("".join(out), changes, segs)
