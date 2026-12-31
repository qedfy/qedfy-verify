// Types for @qedfy/verify/turnstile (golden-vault reference modules, plain ESM; Node >= 20).
export interface TurnstilePolicy { unit: "USDC_micro" | "token_budget" | "tool_call_quota"; reserve: bigint; floor: bigint; }
export interface TurnstileOrder { id: string; amount: bigint; [k: string]: unknown }
export interface TurnstileAnswer { status: 200 | 400 | 409 | 422 | 428; code: string; headers?: Record<string, string>; requestBytes?: Uint8Array; receipt_sha256?: string; }
/** Receiver-side 428 gate: challenge from the receiver's OWN policy + order amount; one-time, fresh receipts only. */
export declare class Turnstile {
  constructor(o: { policy: TurnstilePolicy; trust?: object; maxAgeS?: bigint; used?: Set<string> });
  readonly policy: Readonly<TurnstilePolicy>;
  handle(a: { order: TurnstileOrder; receipt?: Uint8Array | null; resultBytes?: Uint8Array; nowUnix: bigint }): TurnstileAnswer;
}
export declare function turnstileGraph(policy: TurnstilePolicy, order: TurnstileOrder): Record<string, unknown>;
export declare function buildTurnstileChallenge(policy: TurnstilePolicy, order: TurnstileOrder): { status: 428; requestBytes: Uint8Array; headers: Record<string, string> };
export declare const LIMITS: Readonly<Record<string, number>>;
export declare function findCycle(nodes: string[], edges: Array<[string, string, bigint]>): string[] | null;
export declare function validateGraph(kind: string, g: unknown): any;
export declare function buildRequest(kind: string, graph: unknown, prevReceiptSha256?: string): { envelope: any; bytes: Uint8Array; sha256: string };
/** Atomic three-unit quota (USDC_micro, token_budget, tool_call_quota): all units are charged or none. */
export declare class QuotaGate { constructor(limits: Record<string, bigint>); readonly left: Record<string, bigint>; consume(cost: Record<string, bigint>): Record<string, bigint>; }
export declare function liteLlmPreCall(gate: QuotaGate, data: { input_tokens: bigint; max_tokens: bigint }): { allow: true } | { allow: false; status: 429; code: string };
export declare function envoyExtAuthz(gate: QuotaGate, headers: Record<string, string>): any;
export declare function mcpFirewall(gate: QuotaGate, message: unknown): { allow: true } | { allow: false; error: { code: number; message: string } };
export declare function buildApiCatalog(): any;
export declare function validateApiCatalog(x: { content_type: string; body: string }): any;
export declare function serverReceiptHeader(receipt: Uint8Array): { "X-QEDFY-Server-Receipt": string };
export declare function verifyServerReceipt(headers: Record<string, string>, o: { requestBytes: Uint8Array; resultBytes: Uint8Array; nowUnix: bigint; maxAgeS?: bigint; trust?: object }): Record<string, any>;
/** Breaks a 428 <-> 402 ping-pong for one order after `maxFlips` flips (default 2); a 200 resets it. */
export declare class HandshakeLoopGuard { constructor(maxFlips?: number); observe(orderId: string, status: number): number; }
export declare function compileSwarmBudget(o: { unit: string; parent: bigint; children: Array<{ id: string; amount: bigint; expiry: bigint }> }): { graph: any; committed: bigint; free: bigint };
export declare function exportAudit(entries: Array<{ receipt: Uint8Array; requestBytes: Uint8Array; resultBytes: Uint8Array }>, o?: { trust?: object }): { jsonl: string; sha256: string; rows: number; head_receipt_sha256: string | null };
export declare const QEDFY: Readonly<Record<string, any>>;
export declare class M4Error extends Error { code: string; }
export declare function verifyReceipt(bytes: Uint8Array, opts?: object): Record<string, any>;
export declare function decodeReceipt(bytes: Uint8Array): Record<string, any>;
export declare function canonicalJson(v: unknown): string;
export declare function parseCanonicalJson(input: string | Uint8Array): any;
export declare function sha256Hex(bytes: Uint8Array | string): string;
