# Security policy

Please report vulnerabilities privately through GitHub's **Report a vulnerability** (Security tab). Don't open a public issue. You can expect an acknowledgement within 72 hours.

**In scope:** authentication and key handling, ways to bypass the guard that affect many inputs, SSRF through webhooks, data exposure through the audit log or the API.

**Out of scope:** a single reworded prompt that evades the rules tier. That is a known limitation of rule-based detection. Please submit it as an evaluation case through a pull request to `data/guard_eval.jsonl` instead.

## How data is handled
- API keys are stored as SHA-256 hashes. The plaintext is shown once.
- Scanned text is never stored. The audit log keeps a SHA-256 hash and the redacted text.
- Webhook payloads contain metadata only.
- `DELETE /v1/me` revokes the key and anonymises the name and email.
