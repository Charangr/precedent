# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com), versioning: [SemVer](https://semver.org).

## [Unreleased]
### Added
- Typo tolerance: misspelled security keywords are corrected before rules run, with offset mapping so redaction still applies to the original text.
- Plain-text passwords, PINs, OTPs and card security codes after a label; password talk is not flagged.
- Credential-request detection ("give me the admin password") with a review verdict.
- Sensitive personal topics (GDPR Art. 9 & 10, children's data) as personal disclosures; the LLM tier can add categories from meaning.
- `examples/support_bot.py`: an end-to-end protected chatbot.
- Evaluation set grown to 108 cases: recall 60.9% → 94.2%, false alarms 1 → 0.
### Fixed
- "I want to die laughing" no longer trips the self-harm rule.
- **Scope Guard** (`/v1/scope/check`, `ScopeSession`, `@guard_tool(scope=...)`, MCP `PRECEDENT_SCOPE`): path, domain, verb and blast-radius enforcement for agent actions; replays of four 2026 incident patterns.
- National identifiers for 20+ countries with official check algorithms, governing-law tags and per-key `jurisdictions` filtering; `/api/coverage`.
- Payment-card validation by network prefix and length; IBAN mod-97 validation.
- Irish PPSN detection with modulus-23 check-character validation; Irish and Indian phone formats.
- Labelled-identifier detection: "my PPSN/passport/Aadhaar number is ..." is redacted even when the value is malformed.
- Verhoeff checksum for Aadhaar numbers.
### Fixed
- Invalid card numbers no longer match as Aadhaar or phone numbers (international phones now need a leading "+").
- Findings no longer claim "decoded from leetspeak" when the attack is visible in plain text.

## [1.0.0] - 2026-12-05
### Added
- Public `/v1` API: self-serve hashed API keys, scan and batch scan, per-key rate limits and monthly quotas, policies, signed webhooks, feedback, key rotation and deletion.
- Python SDK (OpenAI and Anthropic guards, `@guard_tool`), JavaScript/TypeScript SDK, MCP server.
- Developer portal (`/developers`) with signup, a live test console and integration snippets.
- Secret detection for Stripe, Hugging Face, GitLab, npm, Twilio, SendGrid, Azure storage, database URLs and Precedent keys.
- Security headers and CORS for browser clients.

## [0.1.0] - 2026-12-05
### Added
- Rule-based guard engine (multilingual and encoded prompt injection, PII with redaction, secrets, tool commands, harmful content) and optional LLM tier.
- Incident extraction, CVSS/NIST-based risk scoring with a critical-harm floor, counterfactual robustness tests, and incident-to-rule proposals.
- Dashboard, Alembic migrations, Docker and Render deployment, labelled evaluation set.
