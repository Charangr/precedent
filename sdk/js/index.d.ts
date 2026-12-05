export type Verdict = "allow" | "review" | "block";
export interface Finding { scanner: string; rule: string; severity: string; score: number; evidence: string; view: string; source: string; }
export interface ScanResult { verdict: Verdict; risk: number; redacted_text: string; findings: Finding[]; tier: string; latency_ms: number; event_id?: number; llm_rationale?: string | null; blocked: boolean; }
export interface PrecedentOptions { apiKey?: string; baseUrl?: string; timeoutMs?: number; maxRetries?: number; failOpen?: boolean; fetch?: typeof fetch; }
export type Mode = "input" | "output" | "tool";
export class PrecedentError extends Error { status?: number; }
export class BlockedError extends PrecedentError { result: ScanResult; where: string; }
export class Precedent {
  constructor(opts?: PrecedentOptions);
  scan(text: string, opts?: { mode?: Mode; deep?: boolean }): Promise<ScanResult>;
  scanBatch(texts: string[], opts?: { mode?: Mode; deep?: boolean }): Promise<ScanResult[]>;
  feedback(eventId: number, label: "false_positive" | "false_negative" | "correct", comment?: string): Promise<unknown>;
  me(): Promise<Record<string, unknown>>;
  guard(text: string, opts?: { mode?: Mode; where?: string }): Promise<ScanResult>;
}
export function guardOpenAI<T>(client: T, pc: Precedent, opts?: { scanOutput?: boolean }): T;
export function guardAnthropic<T>(client: T, pc: Precedent, opts?: { scanOutput?: boolean }): T;
