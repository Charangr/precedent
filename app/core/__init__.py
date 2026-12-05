"""Core engine for Precedent: pure Python, no web or database dependencies.

Submodules:
    textnorm    -- normalisation and de-obfuscation helpers
    guard       -- fast rule-based runtime guardrails (tier 1)
    llm         -- optional OpenAI-compatible LLM client (tier 2)
    hybrid      -- two-tier guard: rules first, LLM only for uncertain cases
    extraction  -- structured incident extraction from news text
    scoring     -- Harm / Stakeholder / Accountability risk score (CVSS + NIST AI RMF)
    robustness  -- counterfactual (scenario-based) consistency testing
"""
