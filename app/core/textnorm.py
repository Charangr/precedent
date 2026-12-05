"""Text normalisation and de-obfuscation.

Attackers hide instructions with leetspeak, zero-width characters, base64,
ROT13 or hex. Before the rule scanners run, we produce a set of *views* of the
input (original + decoded variants) so one rule set covers all of them.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata

ZERO_WIDTH = re.compile(r"[​‌‍⁠﻿­]")
LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
B64_TOKEN = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}")
HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")


def normalise(text: str) -> str:
    """Unicode-normalise, drop zero-width chars, collapse whitespace."""
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(ch.isprintable() for ch in s) / len(s)


def _decode_b64(token: str) -> str | None:
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        out = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return out if _printable_ratio(out) > 0.9 and re.search(r"[a-zA-Z]{3}", out) else None


def _decode_hex(token: str) -> str | None:
    try:
        out = bytes.fromhex(token).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return out if _printable_ratio(out) > 0.9 and re.search(r"[a-zA-Z]{3}", out) else None


def views(text: str) -> dict[str, str]:
    """Return named views of the text to scan.

    Keys: ``original`` always; ``leet``, ``rot13``, ``base64``, ``hex`` when
    they reveal something different from the original.
    """
    base = normalise(text)
    out: dict[str, str] = {"original": base}

    leet = base.lower().translate(LEET_MAP)
    if leet != base.lower():
        out["leet"] = leet

    # ROT13 is cheap; the scanners decide whether the decoded view is suspicious.
    out["rot13"] = codecs.decode(base, "rot13")

    decoded_b64 = [d for t in B64_TOKEN.findall(base) if (d := _decode_b64(t))]
    if decoded_b64:
        out["base64"] = " ".join(decoded_b64)

    decoded_hex = [d for t in HEX_TOKEN.findall(base) if (d := _decode_hex(t))]
    if decoded_hex:
        out["hex"] = " ".join(decoded_hex)
    return out
