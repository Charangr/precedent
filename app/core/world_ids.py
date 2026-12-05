"""National identifiers from around the world, each with its official check algorithm
and the privacy law that governs it.

Design rules that keep false positives low:
* Every ID with a defined checksum is validated (a random number rarely passes).
* Purely numeric IDs that look like ordinary numbers (BSN, PESEL, NHS, SIN, TFN ...)
  also need a context keyword within 40 characters before them ("BSN", "NHS no" ...),
  unless written in their distinctive official format (e.g. CPF "123.456.789-09").

Each rule: (name, country, jurisdiction, law, pattern, severity, validator, context, formatted)
"""
from __future__ import annotations

import re
from typing import Callable

# --------------------------------------------------------------------------- #
# check algorithms
# --------------------------------------------------------------------------- #
def digits(v: str) -> str:
    return re.sub(r"\D", "", v)


def luhn(v: str) -> bool:
    d = [int(x) for x in digits(v)]
    if len(d) < 2:
        return False
    total = 0
    for i, x in enumerate(reversed(d)):
        if i % 2:
            x *= 2
            if x > 9:
                x -= 9
        total += x
    return total % 10 == 0


def payment_card(v: str) -> bool:
    """Luhn plus real card-network prefixes and lengths (Visa, Mastercard, Amex, Discover, JCB, Diners,
    UnionPay, Maestro, RuPay). Stops national IDs that happen to pass Luhn being called cards."""
    d = digits(v)
    n = len(d)
    ok = (
        (d[0] == "4" and n in (13, 16, 19))                                   # Visa
        or (51 <= int(d[:2]) <= 55 and n == 16) or (2221 <= int(d[:4]) <= 2720 and n == 16)  # Mastercard
        or (d[:2] in ("34", "37") and n == 15)                                # Amex
        or ((d[:4] == "6011" or d[:2] == "65" or 644 <= int(d[:3]) <= 649) and n in (16, 19))  # Discover
        or (3528 <= int(d[:4]) <= 3589 and n in (16, 19))                     # JCB
        or ((d[:2] in ("36", "38") or 300 <= int(d[:3]) <= 305) and n in (14, 16, 19))  # Diners
        or (d[:2] == "62" and 16 <= n <= 19)                                  # UnionPay
        or (d[:2] in ("50", "56", "57", "58", "67", "63") and 12 <= n <= 19)  # Maestro
        or (d[:2] in ("60", "81", "82") and n == 16)                          # RuPay
    )
    return ok and luhn(d)


def uk_nhs(v: str) -> bool:
    d = [int(x) for x in digits(v)]
    r = 11 - sum(x * w for x, w in zip(d[:9], range(10, 1, -1))) % 11
    r = 0 if r == 11 else r
    return len(d) == 10 and r != 10 and r == d[9]


def au_tfn(v: str) -> bool:
    d = [int(x) for x in digits(v)]
    w = [1, 4, 3, 7, 5, 8, 6, 9, 10] if len(d) == 9 else [10, 7, 8, 4, 6, 3, 5, 1]
    return len(d) in (8, 9) and sum(x * y for x, y in zip(d, w)) % 11 == 0


def au_medicare(v: str) -> bool:
    d = [int(x) for x in digits(v)]
    return len(d) >= 10 and sum(x * w for x, w in zip(d[:8], [1, 3, 7, 9, 1, 3, 7, 9])) % 10 == d[8]


def de_steuer_id(v: str) -> bool:
    """ISO 7064 MOD 11,10."""
    d = [int(x) for x in digits(v)]
    if len(d) != 11:
        return False
    product = 10
    for x in d[:10]:
        s = (x + product) % 10 or 10
        product = (s * 2) % 11
    check = 11 - product
    return (0 if check == 10 else check) == d[10]


def fr_nir(v: str) -> bool:
    c = re.sub(r"\s", "", v.upper())
    body = c[:13].replace("2A", "19").replace("2B", "18")
    return len(c) == 15 and body.isdigit() and 97 - int(body) % 97 == int(c[13:])


_DNI = "TRWAGMYFPDXBNJZSQVHLCKE"


def es_dni(v: str) -> bool:
    c = v.upper().replace("-", "")
    return _DNI[int(c[:8]) % 23] == c[8]


def es_nie(v: str) -> bool:
    c = v.upper().replace("-", "")
    return es_dni("XYZ".index(c[0]).__str__() + c[1:])


_CF_ODD = dict(zip("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                   [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8,
                    12, 14, 16, 10, 22, 25, 24, 23]))


def it_codice_fiscale(v: str) -> bool:
    c = v.upper()
    total = 0
    for i, ch in enumerate(c[:15]):
        if i % 2 == 0:  # odd positions (1-based)
            total += _CF_ODD[ch]
        else:
            total += int(ch) if ch.isdigit() else ord(ch) - 65
    return chr(65 + total % 26) == c[15]


def nl_bsn(v: str) -> bool:
    d = [int(x) for x in digits(v)]
    if len(d) != 9:
        return False
    s = sum(x * w for x, w in zip(d[:8], range(9, 1, -1))) - d[8]
    return s != 0 and s % 11 == 0


def be_nrn(v: str) -> bool:
    d = digits(v)
    if len(d) != 11:
        return False
    check = int(d[9:])
    return 97 - int(d[:9]) % 97 == check or 97 - int("2" + d[:9]) % 97 == check


def pl_pesel(v: str) -> bool:
    d = [int(x) for x in digits(v)]
    return len(d) == 11 and (10 - sum(x * w for x, w in zip(d, [1, 3, 7, 9, 1, 3, 7, 9, 1, 3])) % 10) % 10 == d[10]


def se_personnummer(v: str) -> bool:
    d = digits(v)[-10:]
    return len(d) == 10 and 1 <= int(d[2:4]) <= 12 and luhn(d)


def no_fnr(v: str) -> bool:
    d = [int(x) for x in digits(v)]
    if len(d) != 11:
        return False

    def k(ws: list[int], n: int) -> int | None:
        r = 11 - sum(x * w for x, w in zip(d[:n], ws)) % 11
        return 0 if r == 11 else (None if r == 10 else r)

    return k([3, 7, 6, 1, 8, 9, 4, 5, 2], 9) == d[9] and k([5, 4, 3, 2, 7, 6, 5, 4, 3, 2], 10) == d[10]


_HETU = "0123456789ABCDEFHJKLMNPRSTUVWXY"


def fi_hetu(v: str) -> bool:
    c = v.upper()
    return _HETU[int(c[:6] + c[7:10]) % 31] == c[10]


def br_cpf(v: str) -> bool:
    d = [int(x) for x in digits(v)]
    if len(d) != 11 or len(set(d)) == 1:
        return False
    for n in (9, 10):
        if (sum(x * w for x, w in zip(d[:n], range(n + 1, 1, -1))) * 10) % 11 % 10 != d[n]:
            return False
    return True


_CURP = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"


def mx_curp(v: str) -> bool:
    c = v.upper()
    s = sum(_CURP.index(ch) * (18 - i) for i, ch in enumerate(c[:17]))
    return str((10 - s % 10) % 10) == c[17]


def cn_resident_id(v: str) -> bool:
    c = v.upper()
    s = sum(int(x) * w for x, w in zip(c[:17], [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]))
    return "10X98765432"[s % 11] == c[17]


def jp_my_number(v: str) -> bool:
    d = [int(x) for x in digits(v)]
    if len(d) != 12:
        return False
    s = sum(d[11 - n] * (n + 1 if n <= 6 else n - 5) for n in range(1, 12))
    r = s % 11
    return (0 if r <= 1 else 11 - r) == d[11]


def sg_nric(v: str) -> bool:
    c = v.upper()
    s = sum(int(x) * w for x, w in zip(c[1:8], [2, 7, 6, 5, 4, 3, 2])) + (4 if c[0] in "TG" else 0)
    table = "JZIHGFEDCBA" if c[0] in "ST" else "XWUTRQPNMLK"
    return table[s % 11] == c[8]


def iban(v: str) -> bool:
    c = re.sub(r"\s", "", v.upper())
    if not 15 <= len(c) <= 34:
        return False
    n = "".join(str(int(ch, 36)) for ch in c[4:] + c[:4])
    return int(n) % 97 == 1


VALIDATORS: dict[str, Callable[[str], bool]] = {f.__name__: f for f in [
    luhn, payment_card, uk_nhs, au_tfn, au_medicare, de_steuer_id, fr_nir, es_dni, es_nie, it_codice_fiscale, nl_bsn, be_nrn,
    pl_pesel, se_personnummer, no_fnr, fi_hetu, br_cpf, mx_curp, cn_resident_id, jp_my_number, sg_nric, iban]}

# --------------------------------------------------------------------------- #
# laws
# --------------------------------------------------------------------------- #
LAWS = {
    "EU": "GDPR", "UK": "UK GDPR / Data Protection Act 2018", "US": "State privacy & SSN protection laws (e.g. CCPA/CPRA)",
    "CA": "PIPEDA", "AU": "Privacy Act 1988 (incl. TFN Rule)", "IN": "Digital Personal Data Protection Act 2023",
    "BR": "LGPD", "MX": "LFPDPPP (2025)", "CN": "PIPL", "JP": "APPI & My Number Act", "KR": "PIPA",
    "SG": "PDPA", "ZA": "POPIA", "GLOBAL": "Applies in most jurisdictions", "INTL": "GDPR & banking secrecy rules",
}
REGIONS = {
    "Europe": ["EU", "UK"], "Americas": ["US", "CA", "BR", "MX"], "Asia-Pacific": ["IN", "CN", "JP", "KR", "SG", "AU"],
    "Africa": ["ZA"],
}

# name, country, jurisdiction, pattern, severity, validator, context keywords (None = not needed), formatted regex
WORLD_RULES: list[tuple[str, str, str, str, str, str | None, list[str] | None, str | None]] = [
    ("uk_nino", "United Kingdom", "UK",
     r"\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b", "high", None, None, None),
    ("uk_nhs", "United Kingdom", "UK", r"\b\d{3}[ -]?\d{3}[ -]?\d{4}\b", "high", "uk_nhs", ["nhs"], None),
    ("ca_sin", "Canada", "CA", r"\b[1-79]\d{2}[ -]?\d{3}[ -]?\d{3}\b", "high", "luhn", ["sin", "social insurance"], None),
    ("au_tfn", "Australia", "AU", r"\b\d{3} ?\d{3} ?\d{2,3}\b", "high", "au_tfn", ["tfn", "tax file"], None),
    ("au_medicare", "Australia", "AU", r"\b[2-6]\d{3} ?\d{5} ?\d(?: ?\d)?\b", "high", "au_medicare", ["medicare"], None),
    ("de_steuer_id", "Germany", "EU", r"\b[1-9]\d(?: ?\d{3}){3}\b", "high", "de_steuer_id",
     ["steuer", "idnr", "identifikationsnummer", "tax id"], None),
    ("fr_nir", "France", "EU", r"\b[12] ?\d{2} ?(?:0[1-9]|1[0-2]|[2-9]\d) ?(?:\d{2}|2[AB]) ?\d{3} ?\d{3} ?\d{2}\b",
     "high", "fr_nir", None, None),
    ("es_dni", "Spain", "EU", r"\b\d{8}-?[TRWAGMYFPDXBNJZSQVHLCKE]\b", "high", "es_dni", None, None),
    ("es_nie", "Spain", "EU", r"\b[XYZ]-?\d{7}-?[TRWAGMYFPDXBNJZSQVHLCKE]\b", "high", "es_nie", None, None),
    ("it_codice_fiscale", "Italy", "EU", r"\b[A-Z]{6}\d{2}[A-EHLMPR-T]\d{2}[A-Z]\d{3}[A-Z]\b", "high",
     "it_codice_fiscale", None, None),
    ("nl_bsn", "Netherlands", "EU", r"\b\d{4}\.?\d{2}\.?\d{3}\b|\b\d{9}\b", "high", "nl_bsn",
     ["bsn", "burgerservicenummer", "sofinummer"], None),
    ("be_nrn", "Belgium", "EU", r"\b\d{2}\.?\d{2}\.?\d{2}-?\d{3}\.?\d{2}\b", "high", "be_nrn",
     ["rijksregister", "national number", "numéro national", "insz", "nrn"], r"\d{2}\.\d{2}\.\d{2}-\d{3}\.\d{2}"),
    ("pl_pesel", "Poland", "EU", r"\b\d{11}\b", "high", "pl_pesel", ["pesel"], None),
    ("se_personnummer", "Sweden", "EU", r"\b(?:\d{2})?\d{6}[-+]\d{4}\b", "high", "se_personnummer", None, None),
    ("no_fodselsnummer", "Norway", "EU", r"\b\d{6} ?\d{5}\b", "high", "no_fnr",
     ["fødselsnummer", "fodselsnummer", "personnummer", "fnr"], None),
    ("fi_hetu", "Finland", "EU", r"\b\d{6}[-+A-FU-Y]\d{3}[0-9A-Y]\b", "high", "fi_hetu", None, None),
    ("br_cpf", "Brazil", "BR", r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b", "high", "br_cpf", ["cpf"], r"\d{3}\.\d{3}\.\d{3}-\d{2}"),
    ("mx_curp", "Mexico", "MX", r"\b[A-Z][AEIOUX][A-Z]{2}\d{6}[HMX][A-Z]{5}[0-9A-Z]\d\b", "high", "mx_curp", None, None),
    ("cn_resident_id", "China", "CN",
     r"\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9X]\b", "high", "cn_resident_id", None, None),
    ("jp_my_number", "Japan", "JP", r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b", "high", "jp_my_number",
     ["my number", "mynumber", "マイナンバー", "個人番号"], None),
    ("kr_rrn", "South Korea", "KR", r"\b\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-[1-8]\d{6}\b", "high", None, None, None),
    ("sg_nric", "Singapore", "SG", r"\b[STFG]\d{7}[A-Z]\b", "high", "sg_nric", None, None),
    ("za_id", "South Africa", "ZA", r"\b\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{4}[01]\d{2}\b", "high", "luhn",
     ["id number", "identity number", "id no", "sa id", "rsa id", "identity document"], None),
]

# jurisdiction + country for the detectors defined in guard.py
BUILTIN_META = {
    "email": ("GLOBAL", "—"), "phone": ("GLOBAL", "—"), "credit_card": ("GLOBAL", "—"),
    "ip_address": ("GLOBAL", "—"), "iban": ("INTL", "—"), "us_ssn": ("US", "United States"),
    "india_pan": ("IN", "India"), "india_aadhaar": ("IN", "India"), "ireland_ppsn": ("EU", "Ireland"),
}


def meta_for(rule: str) -> tuple[str, str, str]:
    """(jurisdiction, country, law) for a PII rule name."""
    for name, country, jur, *_ in WORLD_RULES:
        if name == rule:
            return jur, country, LAWS[jur]
    jur, country = BUILTIN_META.get(rule, ("GLOBAL", "—"))
    if rule == "credit_card":
        return jur, country, "PCI DSS"
    return jur, country, LAWS[jur]


def has_context(text: str, start: int, keywords: list[str]) -> bool:
    window = text[max(0, start - 40):start].lower()
    return any(k in window for k in keywords)
