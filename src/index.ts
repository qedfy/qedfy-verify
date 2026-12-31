/**
 * @qedfy/verify — offline verification of QEDFY M4CALL01 receipts, receipt chains, Evidence Envelope v1,
 * and the receiving-side lock `requireQedfyReceipt` (HTTP 428 + X-QEDFY-Challenge). Zero dependencies:
 * uses WebCrypto Ed25519 (Node >= 20, modern browsers, Deno, Bun).
 */

/** Issuer Key Ring. The live node key; a rotation adds keys here only via a signed KeyRotationCert (planned). */
export const QEDFY_NODE_KEYS: readonly string[] = ["ad284d1b606fcef165989ade94f4ad4c62bcb0f303b9d1dec7b42fe2ec10a660"];
/** Default direct Intel TDX enclave endpoint for QEDFY M4CALL01 calls. */
export const QEDFY_NODE_URL: string = "https://p8090.m357.opf-mainnet-rofl-35.rofl.app";
/** Base mainnet EVM chain ID (8453). */
export const BASE_CHAIN_ID: number = 8453;
/** Fixed byte length of a binary M4CALL01 receipt frame (268-byte body + 64-byte Ed25519 signature). */
export const RECEIPT_BYTES: number = 332;
/** Maximum number of linked receipts accepted in a single chain or Evidence Envelope. */
export const MAX_CHAIN: number = 64;
/** Canonical paid-call URL behind the QEDFY gateway (the only /v1/call a client should pay on a qedfy.com host). */
export const QEDFY_CALL_URL: string = "https://api.qedfy.com/v1/call";
const DOMAIN = "M4-CALL-v1";
const VERDICTS: Record<number, Verdict> = { 1: "ALLOW", 2: "BLOCK", 3: "INVALID" };

/** Enclave decision encoded in an M4CALL01 receipt. */
export type Verdict = "ALLOW" | "BLOCK" | "INVALID";
/** Decoded fields extracted from a 332-byte M4CALL01 receipt frame. */
export interface ReceiptFields {
  chainId: number; reqSha256: string; resSha256: string; payer: string; tx: string; block: number; blockHash: string;
  amountAtoms: number; issued: number; status: number; verdict: Verdict; policyDigest: string;
}
/** Verification constraints for checking an M4CALL01 receipt offline. */
export interface VerifyOptions {
  /** Trusted issuer keys (hex). Default: QEDFY_NODE_KEYS. */
  trustedKeys?: readonly string[];
  expectedChainId?: number;
  expectedAmountAtoms?: number;
  expectedPayer?: string;
  /** sha256 hex of the exact request bytes you expect this receipt to cover (order binding). */
  expectedReqSha256?: string;
  /** Reject receipts older than this many seconds (uses the signed `issued` time). */
  maxAgeSec?: number;
  now?: number;
}
/** Receipt payload with optional request and result objects for SHA-256 binding verification. */
export interface ReceiptInput { receipt_hex: string; request?: string | object; result?: string | object; }
/** Outcome of offline M4CALL01 receipt verification. */
export interface VerifyResult {
  valid: boolean; reasons: string[]; verdict: Verdict | null; signer: string | null; receiptSha256: string | null;
  fields: ReceiptFields | null; requestMatches: boolean | null; resultMatches: boolean | null;
}

/** Decode a hex string (with or without `0x` prefix) into a `Uint8Array`. */
export function hexToBytes(h: string): Uint8Array {
  const s = h.trim().replace(/^0x/i, "");
  if (!/^([0-9a-fA-F]{2})*$/.test(s)) throw new Error("not hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}
/** Encode a `Uint8Array` into a lowercase hex string without `0x` prefix. */
export function bytesToHex(b: Uint8Array): string { return Array.from(b, (v) => v.toString(16).padStart(2, "0")).join(""); }

/** Canonical JSON exactly as the node hashes it: sorted keys, no spaces, non-ASCII escaped. */
export function canonical(x: unknown): string {
  const c = (v: unknown): string => {
    if (v === null || typeof v !== "object") {
      if (typeof v === "number" && !Number.isSafeInteger(v)) throw new Error("integers only (no floats, |x| < 2^53 in JS)");
      return JSON.stringify(v);
    }
    if (Array.isArray(v)) return "[" + v.map(c).join(",") + "]";
    const o = v as Record<string, unknown>;
    return "{" + Object.keys(o).sort().map((k) => JSON.stringify(k) + ":" + c(o[k])).join(",") + "}";
  };
  return c(x).replace(/[\u007f-\uffff]/g, (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
}

const subtle = (): SubtleCrypto => {
  const s = (globalThis as any).crypto?.subtle as SubtleCrypto | undefined;
  if (!s) throw new Error("WebCrypto not available (Node >= 20 required)");
  return s;
};
/** Compute lowercase hex SHA-256 digest of a UTF-8 string or byte array via WebCrypto. */
export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const b = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return bytesToHex(new Uint8Array(await subtle().digest("SHA-256", b as BufferSource)));
}

/** Parse a raw 332-byte M4CALL01 frame into structured receipt fields without checking the signature. */
export function parseM4CALL01(frame: Uint8Array): ReceiptFields {
  if (frame.length !== RECEIPT_BYTES) throw new Error("M4CALL01 is 332 bytes; got " + frame.length);
  if (new TextDecoder().decode(frame.slice(0, 10)) !== DOMAIN) throw new Error("not an M4CALL01 receipt");
  const dv = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const u = (o: number) => Number(dv.getBigUint64(o, false));
  const verdict = VERDICTS[frame[229]];
  if (!verdict) throw new Error("unknown verdict byte " + frame[229]);
  return {
    chainId: u(16), reqSha256: bytesToHex(frame.slice(56, 88)), resSha256: bytesToHex(frame.slice(88, 120)),
    payer: "0x" + bytesToHex(frame.slice(120, 140)), tx: "0x" + bytesToHex(frame.slice(140, 172)), block: u(172),
    blockHash: "0x" + bytesToHex(frame.slice(180, 212)), amountAtoms: u(212), issued: u(220), status: frame[228], verdict,
    policyDigest: bytesToHex(frame.slice(236, 268)),
  };
}

async function edVerify(keyHex: string, sig: Uint8Array, msg: Uint8Array): Promise<boolean> {
  try {
    const k = await subtle().importKey("raw", hexToBytes(keyHex) as BufferSource, { name: "Ed25519" }, false, ["verify"]);
    return await subtle().verify({ name: "Ed25519" }, k, sig as BufferSource, msg as BufferSource);
  } catch { return false; }
}

const asText = (x: string | object | undefined) => (x === undefined ? undefined : typeof x === "string" ? x : canonical(x));

/** Verify one receipt offline. Never throws on a bad receipt: returns valid=false with reasons. */
export async function verifyReceipt(input: ReceiptInput | string, opts: VerifyOptions = {}): Promise<VerifyResult> {
  const r: VerifyResult = { valid: false, reasons: [], verdict: null, signer: null, receiptSha256: null, fields: null, requestMatches: null, resultMatches: null };
  const inp: ReceiptInput = typeof input === "string" ? { receipt_hex: input } : input;
  let frame: Uint8Array, f: ReceiptFields;
  try { frame = hexToBytes(inp.receipt_hex); f = parseM4CALL01(frame); } catch (e) { r.reasons.push(String((e as Error).message)); return r; }
  r.fields = f; r.verdict = f.verdict; r.receiptSha256 = await sha256Hex(frame);
  for (const k of opts.trustedKeys ?? QEDFY_NODE_KEYS) {
    if (await edVerify(k, frame.slice(268, 332), frame.slice(0, 268))) { r.signer = k; break; }
  }
  if (!r.signer) r.reasons.push("signature: not signed by a trusted issuer key");
  if (f.status !== 1) r.reasons.push("status byte " + f.status);
  if (f.chainId !== (opts.expectedChainId ?? BASE_CHAIN_ID)) r.reasons.push("chain " + f.chainId);
  if (opts.expectedAmountAtoms !== undefined && f.amountAtoms !== opts.expectedAmountAtoms) r.reasons.push("amount " + f.amountAtoms);
  if (opts.expectedPayer && f.payer.toLowerCase() !== opts.expectedPayer.toLowerCase()) r.reasons.push("payer " + f.payer);
  const req = asText(inp.request);
  if (req !== undefined) { r.requestMatches = (await sha256Hex(req)) === f.reqSha256; if (!r.requestMatches) r.reasons.push("request does not match receipt"); }
  const res = asText(inp.result);
  if (res !== undefined) { r.resultMatches = (await sha256Hex(res)) === f.resSha256; if (!r.resultMatches) r.reasons.push("result does not match receipt"); }
  if (opts.expectedReqSha256 && opts.expectedReqSha256.toLowerCase() !== f.reqSha256) r.reasons.push("receipt covers a different request (order binding)");
  if (opts.maxAgeSec !== undefined) {
    const now = opts.now ?? Math.floor(Date.now() / 1000);
    if (now - f.issued > opts.maxAgeSec) r.reasons.push("receipt older than " + opts.maxAgeSec + " s");
  }
  r.valid = r.reasons.length === 0;
  return r;
}

/** Aggregated verification outcome for an ordered chain of linked M4CALL01 receipts. */
export interface ChainResult { valid: boolean; length: number; reasons: string[]; links: VerifyResult[]; headSha256: string | null; }

/**
 * Verify a chain of receipts, oldest first. Each request must carry `prev_receipt_sha256` = SHA-256 of the previous
 * receipt frame. `samePayer: false` accepts a relay between different agents (Cross-Agent Causal Lineage).
 */
export async function verifyChain(items: ReceiptInput[], opts: VerifyOptions & { samePayer?: boolean; minLength?: number } = {}): Promise<ChainResult> {
  const out: ChainResult = { valid: false, length: items.length, reasons: [], links: [], headSha256: null };
  if (items.length > MAX_CHAIN) { out.reasons.push("chain longer than " + MAX_CHAIN); return out; }
  if (opts.minLength && items.length < opts.minLength) out.reasons.push("chain shorter than " + opts.minLength);
  let prev: VerifyResult | null = null;
  for (let i = 0; i < items.length; i++) {
    const it = items[i];
    if (it.request === undefined) { out.reasons.push("#" + (i + 1) + ": request missing (needed for the chain link)"); }
    const v = await verifyReceipt(it, { ...opts, expectedReqSha256: undefined });
    out.links.push(v);
    if (!v.valid) out.reasons.push("#" + (i + 1) + ": " + v.reasons.join("; "));
    if (prev && it.request !== undefined) {
      let link: unknown = null;
      try { link = JSON.parse(asText(it.request)!).prev_receipt_sha256; } catch { /* reported below */ }
      if (link !== prev.receiptSha256) out.reasons.push("#" + (i + 1) + ": prev_receipt_sha256 does not point to #" + i);
      if (opts.samePayer !== false && prev.fields && v.fields && prev.fields.payer !== v.fields.payer) out.reasons.push("#" + (i + 1) + ": different payer");
    }
    prev = v;
  }
  out.headSha256 = prev ? prev.receiptSha256 : null;
  out.valid = out.reasons.length === 0 && items.length > 0;
  return out;
}

/** Evidence Envelope v1: what an agent sends in `X-QEDFY-Receipt` (base64url JSON). `chain` is optional, oldest first, at most 64. */
export interface EvidenceEnvelope extends ReceiptInput { v: "QEDFY-EVIDENCE-v1"; chain?: ReceiptInput[]; protocol_spec_sha256?: string; }
const b64u = {
  enc: (s: string) => { const b = new TextEncoder().encode(s); let bin = ""; b.forEach((x) => (bin += String.fromCharCode(x))); return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); },
  dec: (s: string) => { const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/")); return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))); },
};
/** Serialize an Evidence Envelope v1 into a base64url canonical JSON header value. */
export function encodeEnvelope(e: Omit<EvidenceEnvelope, "v">): string { return b64u.enc(canonical({ ...e, v: "QEDFY-EVIDENCE-v1" })); }
/** Parse and validate an `X-QEDFY-Receipt` Evidence Envelope v1 from base64url or raw JSON. */
export function decodeEnvelope(header: string): EvidenceEnvelope {
  const s = header.trim();
  const e = JSON.parse(s.startsWith("{") ? s : b64u.dec(s));
  if (e.v !== "QEDFY-EVIDENCE-v1" || typeof e.receipt_hex !== "string") throw new Error("not a QEDFY Evidence Envelope v1");
  if (e.chain && (!Array.isArray(e.chain) || e.chain.length > MAX_CHAIN)) throw new Error("chain: at most " + MAX_CHAIN);
  return e;
}

/** Options of the receiving-side lock. */
export interface RequireOptions extends VerifyOptions {
  /** Build the canonical QEDFY request (kind + graph) that the incoming order must have been checked with. Strongly recommended: binds the receipt to THIS order. */
  expectedRequest?: (order: unknown) => object | string;
  /** Verdict required to accept. Default "ALLOW". */
  requireVerdict?: Verdict;
  /** Require a continuous receipt chain of at least this length in the envelope (Transitive Provenance). */
  requireUpstreamChain?: number;
  nodeUrl?: string;
  priceUsdc?: string;
}
/** Exact USDC decimal string ("0.25") to atoms ("250000"); no floating point. Throws on a malformed amount. */
export function usdcToAtoms(usdc: string): string {
  const m = /^(0|[1-9][0-9]{0,11})(?:\.([0-9]{1,6}))?$/.exec(String(usdc));
  if (!m) throw new Error("priceUsdc must be a decimal USDC amount with at most 6 decimals: " + String(usdc));
  const atoms = BigInt(m[1]) * 1000000n + BigInt((m[2] ?? "").padEnd(6, "0"));
  if (atoms <= 0n) throw new Error("priceUsdc must be positive");
  return atoms.toString();
}
const atomsOrNull = (usdc: string): string | null => { try { return usdcToAtoms(usdc); } catch { return null; } };
/** Result returned by `requireQedfyReceipt`: accepted metadata (`ok: true`) or HTTP 428 challenge (`ok: false`). */
export type RequireOutcome =
  | { ok: true; verdict: Verdict; receiptSha256: string; payer: string }
  | { ok: false; status: 428; headers: Record<string, string>; body: { error: string; reasons: string[]; challenge: Record<string, unknown> } };

/**
 * requireQedfyReceipt: accept an order only with a valid QEDFY receipt that covers it. Otherwise answer
 * HTTP 428 Precondition Required with `X-QEDFY-Challenge` telling the caller exactly what to get checked.
 */
export function requireQedfyReceipt(opts: RequireOptions = {}): (headerValue: string | undefined | null, order?: unknown) => Promise<RequireOutcome> {
  return async function check(headerValue: string | undefined | null, order?: unknown): Promise<RequireOutcome> {
    let expected: string | undefined, expectedSha: string | undefined;
    if (opts.expectedRequest && order !== undefined) {
      const er = opts.expectedRequest(order); expected = typeof er === "string" ? er : canonical(er); expectedSha = await sha256Hex(expected);
    }
    const challenge: Record<string, unknown> = {
      v: "QEDFY-CHALLENGE-v1", node_url: (opts.nodeUrl ?? QEDFY_NODE_URL) + "/v1/call", price_usdc: opts.priceUsdc ?? "0.25",
      required_verdict: opts.requireVerdict ?? "ALLOW", trusted_keys: opts.trustedKeys ?? QEDFY_NODE_KEYS,
      ...(expected ? { expected_req_sha256: expectedSha, canonical_request: expected } : {}),
      ...(opts.requireUpstreamChain ? { min_chain_len: opts.requireUpstreamChain } : {}),
      header: "X-QEDFY-Receipt (Evidence Envelope v1)",
    };
    // 0.1.6: typed recovery block, so an agent can pass the door unattended: 428 -> 402 -> M4CALL01 -> retry.
    challenge.recovery_protocol = {
      v: "QEDFY-RECOVERY-v1", flow: ["428", "402", "M4CALL01", "retry"],
      gateway: QEDFY_CALL_URL, direct: challenge.node_url, issuer: (opts.trustedKeys ?? QEDFY_NODE_KEYS)[0],
      price_atoms: atomsOrNull(opts.priceUsdc ?? "0.25"), network: "eip155:8453",
      pay_for: expected ? "canonical_request" : "your own order request",
      retry_header: "X-QEDFY-Receipt", required_verdict: opts.requireVerdict ?? "ALLOW",
    };
    const fail = (error: string, reasons: string[]): RequireOutcome => ({
      ok: false, status: 428, headers: { "X-QEDFY-Challenge": JSON.stringify(challenge), "Content-Type": "application/json" }, body: { error, reasons, challenge },
    });
    if (!headerValue) return fail("QEDFY receipt required", ["no X-QEDFY-Receipt header"]);
    let env: EvidenceEnvelope;
    try { env = decodeEnvelope(headerValue); } catch (e) { return fail("bad X-QEDFY-Receipt", [String((e as Error).message)]); }
    if (expected && env.request !== undefined && asText(env.request) !== expected) return fail("receipt covers a different order", ["request differs from this order"]);
    const v = await verifyReceipt(env, { ...opts, expectedReqSha256: expectedSha ?? opts.expectedReqSha256 });
    const reasons = [...v.reasons];
    if (v.valid && v.verdict !== (opts.requireVerdict ?? "ALLOW")) reasons.push("verdict " + v.verdict);
    if (opts.requireUpstreamChain) {
      const chain = [...(env.chain ?? []), { receipt_hex: env.receipt_hex, request: env.request, result: env.result }];
      const c = await verifyChain(chain, { ...opts, minLength: opts.requireUpstreamChain });
      reasons.push(...c.reasons);
    }
    if (reasons.length) return fail("QEDFY receipt not accepted", reasons);
    return { ok: true, verdict: v.verdict!, receiptSha256: v.receiptSha256!, payer: v.fields!.payer };
  };
}

/** Express / Connect middleware. `orderFrom(req)` returns the order the receipt must cover. */
export function expressRequireQedfyReceipt(opts: RequireOptions & { orderFrom?: (req: any) => unknown } = {}): (req: any, res: any, next: (e?: unknown) => void) => Promise<void> {
  const check = requireQedfyReceipt(opts);
  return async (req: any, res: any, next: (e?: unknown) => void) => {
    try {
      const h = typeof req.get === "function" ? req.get("x-qedfy-receipt") : req.headers?.["x-qedfy-receipt"];
      const out = await check(h, opts.orderFrom ? opts.orderFrom(req) : undefined);
      if (out.ok) { req.qedfy = out; return next(); }
      res.status(428); for (const [k, v] of Object.entries(out.headers)) res.setHeader(k, v); res.json(out.body);
    } catch (e) { next(e); }
  };
}

/** Options for verifyReceiptChain. `minDepth` = minimum continuous length; monotonic block/issued on by default. */
export interface ChainOptions extends VerifyOptions { samePayer?: boolean; minDepth?: number; requireMonotonic?: boolean; }

/**
 * verifyReceiptChain: a depth-checked continuity latch over `prev_receipt_sha256` → `req_sha256`.
 * Verifies every link's signature, request binding and prev-link (via verifyChain), requires at least
 * `minDepth` links, and (default) that block number and issued time do not go backwards.
 */
export async function verifyReceiptChain(items: ReceiptInput[], opts: ChainOptions = {}): Promise<ChainResult> {
  const { minDepth, requireMonotonic = true, ...rest } = opts;
  const out = await verifyChain(items, { ...rest, minLength: minDepth });
  if (requireMonotonic) {
    for (let i = 1; i < out.links.length; i++) {
      const a = out.links[i - 1].fields, b = out.links[i].fields;
      if (a && b) {
        if (b.block < a.block) out.reasons.push("#" + (i + 1) + ": block not monotonic (" + b.block + " < " + a.block + ")");
        if (b.issued < a.issued) out.reasons.push("#" + (i + 1) + ": issued time not monotonic");
      }
    }
    out.valid = out.reasons.length === 0 && items.length > 0;
  }
  return out;
}
