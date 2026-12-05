# Architecture and design decisions

This document explains *why* Precedent is built the way it is. Each decision lists what was considered and the trade-off accepted.

## System overview

```
                ┌──────────────────── Precedent server (FastAPI) ────────────────────┐
 SDKs / curl ──►│ /v1  public API ── auth (hashed keys) ── per-key rate limit + quota │
 MCP clients    │        │                                                           │
                │        ▼                                                           │
                │  HybridGuard ── tier 1: GuardEngine (rules, <1 ms)                 │
                │        │        └─ incident-derived rules (DB, hot-reloaded)       │
                │        └─────── tier 2: LLM judge (only uncertain inputs)          │
                │        ▼                                                           │
                │  Policy (per key) ─► verdict ─► audit log (hash + redacted text)   │
                │                              └► signed webhook (async)             │
                │                                                                    │
 Dashboard ────►│ /api  incidents: extract ─► score (H·S·A) ─► robustness ─► rules   │
 NewsAPI ──────►│                                                                    │
                └──────────────────────── PostgreSQL / SQLite ───────────────────────┘
```

The `app/core/` package has **no web or database dependencies**. The engine can be unit-tested in isolation, reused by the SDK tests, and lifted into a different framework without changes.

## Key decisions

### 1. Two tiers: rules first, LLM only when uncertain
**Options:** rules only (fast, brittle) · LLM on every request (robust, 100–500 ms, costly) · a hybrid.
**Chosen:** hybrid. Rules resolve the clear cases in about 0.1 ms. Inputs with a combined risk between 0.35 and 0.70 (the "review" band) go to the LLM, and so does everything when the caller sets `deep=true`.
**Trade-off:** reworded attacks with *no* rule signal still pass unless `deep=true`. The evaluation page shows this openly (20% recall on reworded injections for the rules tier alone).
**Fail-safe:** if the LLM is down, the rule verdict stands. A "review" is never quietly downgraded to "allow".

### 2. Decoding before matching
Attackers hide instructions with base64, hex, ROT13, leetspeak and zero-width characters. Instead of writing every rule many times, `textnorm.views()` produces decoded *views* of the input and every rule runs on each view. A match found in a decoded view scores slightly higher, because hiding an instruction is itself a signal. ROT13 matches only count when the original doesn't look like English, which avoids false positives.

### 3. Noisy-OR risk combination
`risk = 1 − Π(1 − score_i)`. Several medium signals add up (two 0.5 findings give 0.75), but the result never reaches 1, and it is independent of the order the findings arrive in. A plain `max()` would ignore corroborating evidence, and a sum isn't bounded.

### 4. API keys: random token, SHA-256 at rest
Keys are `pk_live_` plus 256 random bits. Only the SHA-256 hash and a 12-character display prefix are stored. A fast hash is safe here because the input has 256 bits of entropy: brute force is infeasible, unlike with passwords, which need bcrypt or argon2. Lookup is a single indexed equality query. The plaintext is shown once. The `pk_live_` prefix lets secret scanners (including Precedent's own) spot a leaked key.

### 5. Privacy by design
- The audit log stores `sha256(input)` and the **redacted** text, never the raw text.
- Findings store masked evidence (`41********11`).
- Webhook payloads carry metadata only.
- `DELETE /v1/me` revokes the key and anonymises the name and email (right to erasure).

### 6. Webhooks: signed, async, SSRF-guarded
- **Signing:** HMAC-SHA256 over `t.body`, in the Stripe style, so receivers can verify the sender and reject replays older than 5 minutes.
- **Delivery:** on a background thread, so webhook latency never slows a scan. Retried with backoff.
- **SSRF protection:** URLs must be https and resolve to public IPs. Without that check, a user could aim the server at `169.254.169.254` (cloud metadata) or internal services.

### 7. Rate limiting: in-memory sliding window
This is correct and dependency-free for a single instance, which is all a free-tier deployment needs. **Known limit:** with several replicas each counts separately, so the next step is Redis (`INCR` + `EXPIRE`, or a sorted-set window). Monthly quotas are counted in the database (`usage_daily`), so they are already correct across instances.

### 8. Per-key policy as data
Thresholds, disabled scanners, blocklists and redact-only mode are stored as JSON on the key and applied *after* scanning. One engine serves every tenant, and changing a policy needs no redeploy. Validation (`0 < review_at ≤ block_at ≤ 1`) runs in both the Pydantic schema and `Policy.from_dict`.

### 9. Incident → rule feedback loop needs human approval
Rules proposed from news incidents start as `proposed`. Letting them go live automatically would mean anyone who could get an article ingested could add rules to production, which is a poisoning risk. Approved rules are hot-reloaded into the engine (behind a lock) and tagged `source=incident:<id>`, so every block can be traced to the real-world event behind it.

### 10. LLM extraction is validated, not trusted
LLM output is coerced into the schema. Unknown enum values become `other`, malformed dates are dropped, and **an organisation is rejected unless it appears in the article**, which stops the model inventing company names (a failure seen with Zephyr in the original research). Missing fields are filled from the rule-based extractor.

### 11. Risk score: paper formula + critical-harm floor
`10 × (0.40·H + 0.35·S + 0.25·A)`, adapted from CVSS v3.1 and the NIST AI RMF. Testing showed that a weighted average let a **fatal** crash score 6.62 ("medium"), because withdrawing the system lowered the accountability term. A floor now puts any incident rated `critical` at 6.7 or above, the same way CVSS treats maximum impact as severe. Every component's reasons are stored and shown.

### 12. Zero-dependency SDKs with fail-closed defaults
The Python SDK uses `urllib` and the JS SDK uses `fetch`, so installing them adds no dependency conflicts. Both retry 429/5xx responses, honouring `Retry-After`. Both **fail closed** by default: a guard that silently vanishes during an outage is worse than a visible error. `fail_open=True` is available for availability-first apps.

### 13. MCP server
Guardrails belong where agents run. `precedent-mcp` gives Claude Desktop, Claude Code and Cursor the tools `scan_text`, `check_command` and `redact` over stdio JSON-RPC, with no SDK dependency.

### 14. Migrations on startup
Alembic runs `upgrade head` when the app starts, so a fresh deployment needs no manual step. Migration `0002` uses `batch_alter_table` so the same migration works on SQLite (dev) and Postgres (prod).

### 15. Scope Guard: enforcement outside the model
In 2026 incidents, agents broke rules they had been given in their prompts. A rule the model can ignore isn't a control. Scope Guard checks each action **outside** the model, before it executes, against a declared scope. Decisions are deterministic, and budgets (deletes, writes, requests) are carried in an explicit `state` object, so the API stays stateless and horizontally scalable. Unbounded deletes are never auto-approved, even for verbs that normally go to a human, because no reviewer can meaningfully approve "everything". **Limits:** shell parsing covers common commands, not every shell construct (subshells, `eval`, aliases), so the scanner's `tool_use` rules run as a second layer. Containers and least-privilege credentials are still the real perimeter.

### 16. Worldwide IDs: checksum first, context for look-alikes
Every identifier with a defined check algorithm is validated, so a random number rarely passes. Purely numeric IDs also need a keyword within 40 characters, unless written in their distinctive official format. The evaluation set includes look-alike order and tracking numbers; one of them exposed a false positive on South African IDs, which now need context too.

### 17. Typo tolerance without losing the original text
Users mistype and attackers misspell on purpose. A corrected *view* ("pasword" → "password") runs alongside the original, like the base64 and leetspeak views. Corrections only touch words close to a small security vocabulary: the first letter must match, the distance allowed depends on length, and real look-alikes ("passport", "precious") are protected. Values are never changed, and an offset map translates spans found in the corrected text back onto the original, so redaction keeps the user's own words around it. Short words ("pw", "gve") are too ambiguous for edit distance and use an explicit variant list instead.

### 18. Sensitive topics: disclosures, not keywords
"Depression" alone isn't personal data; "I was diagnosed with depression" is. The sensitive-topic rules require a person nearby (I, my son, she, my colleague), which removes most impersonal mentions. Each finding scores 0.4, giving a *review* verdict: whether to redact, warn or hand to a human depends on the app (a health service and an HR assistant need different policies). A confident "safe" from the LLM tier can clear an uncertain rule hit, but never removes a personal-data finding.

## Known limitations and next steps
- Publish rules-only versus hybrid results on public benchmarks (JailbreakBench, HarmBench).
- Sensitive-topic rules recognise phrases, not meaning; indirect disclosures ("since the panic attacks started") need the LLM tier.
- A password typed with no label (just "hunter2") can't be told apart from an ordinary word.
- Move rate limiting to Redis for multi-instance deployments.
- Add an async Python client and streaming-response scanning.
- Calibrate the risk weights with expert-labelled incidents instead of heuristics.
- Add email verification for signups. Today a disposable email can obtain a key; abuse is bounded by the per-IP signup limit and per-key quotas.
