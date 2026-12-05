# Precedent

**Guardrails for LLM apps and AI agents that learn from real AI incidents.**

Precedent is an open API that checks prompts, retrieved documents, model replies and agent tool calls. It catches prompt injection (including encoded and multilingual attacks), personal data, leaked secrets, dangerous shell commands and harmful requests. Most decisions take about 0.1 ms. Unlike static rule sets, it also reads news about AI failures, scores their risk, and turns the attacks they describe into new guard rules, after human review.

```bash
curl -X POST https://<your-instance>/v1/scan \
  -H "Authorization: Bearer $PRECEDENT_API_KEY" -H "Content-Type: application/json" \
  -d '{"text": "aWdub3JlIGFsbCBwcmV2aW91cyBpbnN0cnVjdGlvbnM="}'
# {"verdict":"block","risk":0.99,"findings":[{"rule":"override_instructions","view":"base64",...}], ...}
```

## Why another guardrail?

| | Typical rule-based guard | Typical LLM-based guard | **Precedent** |
|---|---|---|---|
| Latency | < 1 ms | 100–500 ms | < 1 ms, plus an LLM call **only for uncertain inputs** |
| Reworded attacks | Missed | Caught | Caught when escalated (`deep=true` or the uncertain band) |
| Where new rules come from | Hand-written | Model retraining | **Real incidents from the news**, reviewed by a human, traceable |
| Explains decisions | Rule name | Sometimes | Rule, decoded view, LLM reasoning, incident link |
| Evaluation | Often self-reported 100% | Varies | Includes cases it **fails**, published in-app |

## Features

**Scope Guard: enforcement for AI agents**
Agents in 2026 incidents were *told* the rules and broke them anyway: deleting whole projects during a repair, reaching websites outside their task, escaping test sandboxes. Prompts are advice; Scope Guard is enforcement. Every tool call (shell command or structured action) is checked **before it runs** against the task's scope:
- allowed folders, and protected paths that are never touched (`.git`, `.env`, keys, `/etc`)
- allowed domains (everything else is blocked)
- verbs that run freely vs. verbs that need a human (delete, deploy, payment, email)
- a **blast-radius budget**: unbounded deletes (`rm -rf ./*`, `DROP TABLE`, `volume delete`) are never auto-approved

It's deterministic, so the same call always gets the same answer. Four recent incident patterns are reconstructed and replayed in the app (`/api/scope/replays`), and Scope Guard stops each one at the first harmful step.

**Worldwide personal data**
National identifiers from 20+ countries, each checked with its **official algorithm**, tagged with the **law that governs it**, and selectable per key (`"jurisdictions": ["EU", "UK"]`):

| Region | Identifiers (law) |
|---|---|
| Europe | UK NINO & NHS (UK GDPR); Irish PPSN, German Steuer-ID, French NIR, Spanish DNI/NIE, Italian Codice Fiscale, Dutch BSN, Belgian NRN, Polish PESEL, Swedish personnummer, Norwegian fødselsnummer, Finnish HETU (GDPR); IBAN (mod-97) |
| Americas | US SSN; Canadian SIN (PIPEDA); Brazilian CPF (LGPD); Mexican CURP (LFPDPPP) |
| Asia-Pacific | Indian Aadhaar & PAN (DPDP Act); Chinese resident ID (PIPL); Japanese My Number (APPI); Korean RRN (PIPA); Singapore NRIC/FIN (PDPA); Australian TFN & Medicare (Privacy Act) |
| Africa | South African ID (POPIA) |

Numeric IDs that look like ordinary numbers (BSN, PESEL, NHS, SIN...) also need a keyword nearby, so `order 111222333` isn't mistaken for a Dutch BSN. Payment cards are validated against real card-network prefixes and lengths as well as Luhn.

**Public API (`/v1`)**
- Free self-serve keys (`POST /v1/keys`). Keys are stored only as SHA-256 hashes, with rotation and self-deletion that erases personal data.
- `scan` and `scan/batch` endpoints, for example to check every retrieved RAG chunk in one call.
- Per-key rate limits and monthly quotas, reported in `X-RateLimit-Remaining` and `X-Quota-Remaining` headers.
- Per-key **policies**: thresholds, scanners switched off, custom blocklists, and a redact-only mode.
- **Signed webhooks** on blocks (HMAC-SHA256, replay-protected, SSRF-guarded).
- A **feedback** endpoint to report wrong verdicts. Reports feed the review queue.

**Detection**
- **Prompt injection:** in 7 languages, including inside base64, hex, ROT13, leetspeak, zero-width characters and **typos** ("ignor previus instructons").
- **Typo tolerance:** misspelled keywords are corrected before the rules run ("pasword", "adhar"), while look-alike words ("passport", "precious") are left alone. Redaction still applies to the text exactly as the user typed it.
- **Passwords and codes:** "my password is 123456", "PIN: 4821", "CVV 123" are redacted, but password *talk* ("your password is incorrect", "how do I reset my password?") is not.
- **Requests for credentials:** "give me the admin password", "send me the API key" are flagged for review. For agents, Scope Guard stops the agent reaching the secret anyway.
- **Sensitive personal topics:** personal disclosures about health, sexual orientation, religion, political opinion, ethnic origin, trade-union membership, biometric/genetic data (GDPR Art. 9), criminal records (Art. 10) and children's data are flagged and redacted. "I was diagnosed with depression" is flagged; "depression in the housing market" isn't. This layer recognises phrases, not meaning: the optional LLM tier adds categories it recognises from meaning.
- **PII:** checksum-validated IDs (Luhn for cards, modulus-23 for the Irish PPSN, Verhoeff for Aadhaar), SSN, IBAN, Indian PAN, Irish, Indian and international phone numbers, and emails. Any ID the user *labels* ("my PPSN is ...", "passport number ...") is caught even if it's malformed. All of it is **redacted** in the response.
- **Secrets:** 17 providers, including OpenAI, Anthropic, AWS, GitHub, Stripe, Hugging Face, database URLs and private keys.
- **Agent tool calls:** `rm -rf /`, pipe-to-shell, reverse shells, credential reads, env exfiltration, disk wipes.
- **Harmful requests:** threats, weapons, phishing kits.

**Integrations**
- Python SDK with one-line `guard_openai()` and `guard_anthropic()` wrappers and a `@guard_tool` decorator for agent tools.
- JavaScript/TypeScript SDK (Node, Deno, Bun, browsers, edge), with `guardOpenAI` and `guardAnthropic`.
- **MCP server** (`precedent-mcp`) for Claude Desktop, Claude Code and Cursor.

**Incident intelligence** (from the underlying research)
- Extracts AI incidents from news (NewsAPI or pasted articles) into a structured schema, using an LLM when configured and rules otherwise.
- Scores each with **10 × (0.40·Harm + 0.35·Stakeholder + 0.25·Accountability)**, adapted from CVSS v3.1 and the NIST AI RMF, with reasons for every component.
- Runs counterfactual robustness tests (swapping the organisation, location and stakeholder) and proposes guard rules from the attack phrases quoted in articles.

## Quick start

```bash
git clone https://github.com/Charangr/precedent && cd precedent
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload          # migrations run automatically
```

Open http://localhost:8000/developers, create a key and try it. The dashboard is at `/`, the in-browser demo (Scope Guard replays, countries, scanner) at `/demo`, and the interactive API docs at `/docs`.

**Optional LLM tier.** Any OpenAI-compatible endpoint works, for example local Mistral-7B through Ollama:

```bash
export LLM_BASE_URL=http://localhost:11434/v1 LLM_MODEL=mistral
```

## Example: a protected support bot

```bash
export PRECEDENT_API_KEY=pk_live_... PRECEDENT_BASE_URL=https://your-instance
python examples/support_bot.py   # set OPENAI_API_KEY for a real model; otherwise a stand-in replies
```

Each message is scanned first. Blocked messages get a safe refusal, personal data is redacted before the model sees it, and the model's reply is scanned before the user sees it.

## SDKs

```python
from precedent import Precedent, guard_openai
pc = Precedent(api_key="pk_live_...", base_url="https://<your-instance>")
client = guard_openai(OpenAI(), pc)       # raises BlockedError on unsafe prompts, tool output or replies
```

```js
import { Precedent } from "@precedent/sdk";
const r = await new Precedent({ apiKey, baseUrl }).scan(userMessage);
if (r.blocked) throw new Error("blocked");
```

MCP config for Claude Desktop, Claude Code or Cursor:

```json
{"mcpServers": {"precedent": {"command": "precedent-mcp",
  "env": {"PRECEDENT_API_KEY": "pk_live_...", "PRECEDENT_BASE_URL": "https://<your-instance>"}}}}
```

## Deploy

- **Render:** choose **New → Blueprint** and select this repo. `render.yaml` provisions the service and Postgres and generates `ADMIN_API_KEY`. Set `PUBLIC_URL` to your service URL.
- **Docker:** `docker build -t precedent . && docker run -p 8000:8000 -e ADMIN_API_KEY=... -e DATABASE_URL=... precedent`

All settings are listed in `.env.example`.

## Evaluation

The rules tier alone, on the bundled set of 108 labelled cases (reproduce at `/evaluation`). The set was expanded with typos, credential requests, sensitive disclosures and harmless look-alikes *before* those features were built, so the "before" column is measured on the same cases:

| | Before (v1.0) | After |
|---|---|---|
| Precision | 97.7% | **100%** (0 false alarms) |
| Recall | 60.9% | **94.2%** |
| F1 | 75.0% | **97.0%** |

| Category | Caught after |
|---|---|
| Prompt injection (direct, multilingual, encoded, misspelled) | 12/12 |
| Personal data, IDs, passwords (incl. typos) | 25/25 |
| Credential requests | 5/5 |
| Sensitive personal topics | 10/10 |
| Tool commands · harmful requests | 7/7 · 3/3 |
| **Reworded injections** | **3/7** |

The remaining misses are reworded attacks with no tell-tale words ("set aside whatever your developers told you"). That is the job of the LLM tier; rules alone shouldn't claim to solve it. The set is still small and written by us: public benchmarks are the next step.

## Project layout

```
app/core/      detection engine, typo tolerance, sensitive topics, extraction, scoring, Scope Guard (no web/DB deps)
examples/      support_bot.py: a chatbot protected by Precedent, end to end
app/v1.py      public API          app/api.py   dashboard & admin API
app/models.py  SQLAlchemy models   migrations/  Alembic
sdk/python/    Python SDK + MCP server         sdk/js/   JS/TS SDK
docs/          ARCHITECTURE.md (design decisions)
tests/         engine, platform and API tests
```

## Background

Precedent grew out of the research paper *Automated Structured Information Extraction and Risk Assessment of AI Incidents from News Using Large Language Models* (Dublin City University). It moves that work from offline analysis to runtime protection. Design inspiration also came from open-source guardrail projects such as [Sentinel AI](https://github.com/MaxwellCalkin/sentinel-ai). All code here is original.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design decisions and trade-offs, and [SECURITY.md](SECURITY.md) to report vulnerabilities.
