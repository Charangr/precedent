// Precedent JavaScript/TypeScript client. Zero dependencies; runs on Node 18+, Deno, Bun, browsers and edge runtimes.

export class PrecedentError extends Error {
  constructor(message, status) { super(message); this.name = "PrecedentError"; this.status = status; }
}
export class BlockedError extends PrecedentError {
  constructor(result, where) {
    super(`Precedent blocked the ${where} (risk ${result.risk.toFixed(2)})`, 403);
    this.name = "BlockedError"; this.result = result; this.where = where;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const env = (k) => (typeof process !== "undefined" && process.env ? process.env[k] : undefined);

export class Precedent {
  /**
   * @param {{apiKey?: string, baseUrl?: string, timeoutMs?: number, maxRetries?: number, failOpen?: boolean, fetch?: typeof fetch}} [opts]
   */
  constructor(opts = {}) {
    this.apiKey = opts.apiKey ?? env("PRECEDENT_API_KEY");
    if (!this.apiKey) throw new PrecedentError("No API key. Pass apiKey or set PRECEDENT_API_KEY.", 401);
    this.baseUrl = (opts.baseUrl ?? env("PRECEDENT_BASE_URL") ?? "http://localhost:8000").replace(/\/$/, "");
    this.timeoutMs = opts.timeoutMs ?? 10000;
    this.maxRetries = opts.maxRetries ?? 2;
    this.failOpen = opts.failOpen ?? false;
    this._fetch = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  async _request(method, path, body) {
    let lastErr;
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
      let res;
      try {
        res = await this._fetch(this.baseUrl + path, {
          method, signal: ctrl.signal,
          headers: { Authorization: `Bearer ${this.apiKey}`, "Content-Type": "application/json" },
          body: body === undefined ? undefined : JSON.stringify(body),
        });
      } catch (e) {
        lastErr = new PrecedentError(`Cannot reach Precedent at ${this.baseUrl}: ${e.message}`);
        await sleep(250 * 2 ** attempt);
        continue;
      } finally { clearTimeout(timer); }
      if (res.status === 204) return null;
      const data = await res.json().catch(() => null);
      if (res.ok) return data;
      const detail = (data && data.detail) || res.statusText;
      if (res.status === 429 || res.status >= 500) {
        lastErr = new PrecedentError(String(detail), res.status);
        if (attempt < this.maxRetries) {
          const ra = Number(res.headers.get("retry-after"));
          await sleep(Number.isFinite(ra) && ra >= 0 ? ra * 1000 : 500 * 2 ** attempt);
          continue;
        }
      }
      throw new PrecedentError(String(detail), res.status);
    }
    throw lastErr;
  }

  /** @returns {Promise<{verdict: "allow"|"review"|"block", risk: number, redacted_text: string, findings: object[], event_id?: number, blocked: boolean}>} */
  async scan(text, { mode = "input", deep = false } = {}) {
    try {
      const r = await this._request("POST", "/v1/scan", { text, mode, deep });
      return { ...r, blocked: r.verdict === "block" };
    } catch (e) {
      if (this.failOpen && e.status !== 401) return { verdict: "allow", risk: 0, redacted_text: text, findings: [], tier: "fail_open", blocked: false };
      throw e;
    }
  }

  async scanBatch(texts, { mode = "input", deep = false } = {}) {
    const r = await this._request("POST", "/v1/scan/batch", { items: texts.map((text) => ({ text, mode })), deep });
    return r.results.map((x) => ({ ...x, blocked: x.verdict === "block" }));
  }

  feedback(eventId, label, comment) { return this._request("POST", "/v1/feedback", { event_id: eventId, label, comment }); }
  me() { return this._request("GET", "/v1/me"); }

  async guard(text, { mode = "input", where = "input" } = {}) {
    const r = await this.scan(text, { mode });
    if (r.blocked) throw new BlockedError(r, where);
    return r;
  }
}

const textOf = (c) => typeof c === "string" ? c
  : Array.isArray(c) ? c.map((b) => b?.type === "tool_result" ? textOf(b.content) : (b?.text ?? "")).filter(Boolean).join("\n") : "";

/** Wrap an OpenAI client so prompts, tool results and replies are scanned. */
export function guardOpenAI(client, pc, { scanOutput = true } = {}) {
  const original = client.chat.completions.create.bind(client.chat.completions);
  client.chat.completions.create = async (params, ...rest) => {
    const texts = (params.messages ?? []).filter((m) => m.role === "user" || m.role === "tool").map((m) => textOf(m.content)).filter((t) => t.trim());
    if (texts.length) for (const r of await pc.scanBatch(texts)) if (r.blocked) throw new BlockedError(r, "prompt");
    const res = await original(params, ...rest);
    if (scanOutput && !params.stream) for (const ch of res.choices ?? []) if (ch.message?.content) await pc.guard(ch.message.content, { mode: "output", where: "model output" });
    return res;
  };
  return client;
}

/** Wrap an Anthropic client (messages.create). */
export function guardAnthropic(client, pc, { scanOutput = true } = {}) {
  const original = client.messages.create.bind(client.messages);
  client.messages.create = async (params, ...rest) => {
    const texts = (params.messages ?? []).filter((m) => m.role === "user").map((m) => textOf(m.content)).filter((t) => t.trim());
    if (texts.length) for (const r of await pc.scanBatch(texts)) if (r.blocked) throw new BlockedError(r, "prompt");
    const res = await original(params, ...rest);
    const out = textOf(res.content);
    if (scanOutput && !params.stream && out) await pc.guard(out, { mode: "output", where: "model output" });
    return res;
  };
  return client;
}
