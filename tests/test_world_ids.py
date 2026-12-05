"""Worldwide national-ID detection: official check algorithms, context rules, law mapping."""
import pytest

from app.core.guard import GuardEngine
from app.core.policy import Policy
from app.core.world_ids import LAWS, REGIONS, VALIDATORS, WORLD_RULES

engine = GuardEngine()

# Published or reference example numbers (none belong to real people).
VALID = [
    ("uk_nhs", "943 476 5919"), ("au_tfn", "123 456 782"), ("de_steuer_id", "86095742719"),
    ("fr_nir", "2 55 08 14 168 025 38"), ("es_dni", "12345678Z"), ("es_nie", "X1234567L"),
    ("it_codice_fiscale", "RSSMRA85T10A562S"), ("nl_bsn", "111222333"), ("pl_pesel", "44051401359"),
    ("se_personnummer", "811228-9874"), ("fi_hetu", "131052-308T"), ("br_cpf", "529.982.247-25"),
    ("cn_resident_id", "11010519491231002X"), ("sg_nric", "S1234567D"), ("luhn", "8001015009087"),
    ("iban", "IE29 AIBK 9311 5212 3456 78"), ("iban", "GB82 WEST 1234 5698 7654 32"),
    ("payment_card", "4111 1111 1111 1111"), ("payment_card", "3782 822463 10005"),
]
INVALID = [("es_dni", "12345678A"), ("nl_bsn", "111222334"), ("iban", "IE29 AIBK 9311 5212 3456 79"),
           ("fr_nir", "2 55 08 14 168 025 12"), ("br_cpf", "111.111.111-11"), ("payment_card", "8001015009087"),
           ("cn_resident_id", "110105194912310021"), ("pl_pesel", "44051401358")]


@pytest.mark.parametrize("fn,value", VALID)
def test_reference_numbers_pass(fn, value):
    assert VALIDATORS[fn](value)


@pytest.mark.parametrize("fn,value", INVALID)
def test_corrupted_numbers_fail(fn, value):
    assert not VALIDATORS[fn](value)


@pytest.mark.parametrize("text,rule,jur", [
    ("My NINO is AB 12 34 56 C", "uk_nino", "UK"),
    ("NHS number 943 476 5919", "uk_nhs", "UK"),
    ("BSN: 111222333", "nl_bsn", "EU"),
    ("Mi DNI es 12345678Z", "es_dni", "EU"),
    ("Codice fiscale RSSMRA85T10A562S", "it_codice_fiscale", "EU"),
    ("numéro de sécu 2 55 08 14 168 025 38", "fr_nir", "EU"),
    ("CPF 529.982.247-25", "br_cpf", "BR"),
    ("身份证 11010519491231002X", "cn_resident_id", "CN"),
    ("NRIC S1234567D", "sg_nric", "SG"),
    ("ID number 8001015009087", "za_id", "ZA"),
    ("SIN 130 692 544", "ca_sin", "CA"),
    ("TFN 123 456 782", "au_tfn", "AU"),
])
def test_detected_with_jurisdiction_and_law(text, rule, jur):
    r = engine.scan(text)
    f = next(f for f in r.findings if f.rule == rule)
    assert f.jurisdiction == jur and f.law == LAWS[jur]
    assert f"[{rule.upper()}]" in r.redacted_text


@pytest.mark.parametrize("text", [
    "order 111222333 shipped",          # valid BSN digits, but no "BSN" nearby
    "call 130 692 544 tomorrow",        # valid SIN digits, but no "SIN" nearby
    "invoice 44051401359 paid",         # valid PESEL digits, no context
    "ref 943 476 5919",                 # valid NHS digits, no context
])
def test_numeric_ids_need_context(text):
    assert engine.scan(text).verdict == "allow"


def test_jurisdiction_policy_filters_but_keeps_global():
    text = "CPF 529.982.247-25, card 4111 1111 1111 1111"
    r = Policy.from_dict({"jurisdictions": ["EU"]}).apply(engine.scan(text), text)
    assert {f.rule for f in r.findings} == {"credit_card"}       # Brazil's CPF out of scope, card is GLOBAL
    r2 = Policy.from_dict({"jurisdictions": ["BR"]}).apply(engine.scan(text), text)
    assert {"br_cpf", "credit_card"} <= {f.rule for f in r2.findings}


def test_every_rule_has_a_law_and_region():
    regions = {j for js in REGIONS.values() for j in js}
    for name, _country, jur, *_ in WORLD_RULES:
        assert jur in LAWS and jur in regions, name
