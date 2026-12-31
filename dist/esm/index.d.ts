/**
 * @qedfy/verify — offline verification of QEDFY M4CALL01 receipts, receipt chains, Evidence Envelope v1,
 * and the receiving-side lock `requireQedfyReceipt` (HTTP 428 + X-QEDFY-Challenge). Zero dependencies:
 * uses WebCrypto Ed25519 (Node >= 20, modern browsers, Deno, Bun).
 */
/** Issuer Key Ring. The live node key; a rotation adds keys here only via a signed KeyRotationCert (planned). */
export declare const QEDFY_NODE_KEYS: readonly string[];
/** Default direct Intel TDX enclave endpoint for QEDFY M4CALL01 calls. */
export declare const QEDFY_NODE_URL: string;
/** Base mainnet EVM chain ID (8453). */
export declare const BASE_CHAIN_ID: number;
/** Fixed byte length of a binary M4CALL01 receipt frame (268-byte body + 64-byte Ed25519 signature). */
export declare const RECEIPT_BYTES: number;
/** Maximum number of linked receipts accepted in a single chain or Evidence Envelope. */
export declare const MAX_CHAIN: number;
/** Canonical paid-call URL behind the QEDFY gateway (the only /v1/call a client should pay on a qedfy.com host). */
export declare const QEDFY_CALL_URL: string;
/** Enclave decision encoded in an M4CALL01 receipt. */
export type Verdict = "ALLOW" | "BLOCK" | "INVALID";
/** Decoded fields extracted from a 332-byte M4CALL01 receipt frame. */
export interface ReceiptFields {
    chainId: number;
    reqSha256: string;
    resSha256: string;
    payer: string;
    tx: string;
    block: number;
    blockHash: string;
    amountAtoms: number;
    issued: number;
    status: number;
    verdict: Verdict;
    policyDigest: string;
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
export interface ReceiptInput {
    receipt_hex: string;
    request?: string | object;
    result?: string | object;
}
/** Outcome of offline M4CALL01 receipt verification. */
export interface VerifyResult {
    valid: boolean;
    reasons: string[];
    verdict: Verdict | null;
    signer: string | null;
    receiptSha256: string | null;
    fields: ReceiptFields | null;
    requestMatches: boolean | null;
    resultMatches: boolean | null;
}
/** Decode a hex string (with or without `0x` prefix) into a `Uint8Array`. */
export declare function hexToBytes(h: string): Uint8Array;
/** Encode a `Uint8Array` into a lowercase hex string without `0x` prefix. */
export declare function bytesToHex(b: Uint8Array): string;
/** Canonical JSON exactly as the node hashes it: sorted keys, no spaces, non-ASCII escaped. */
export declare function canonical(x: unknown): string;
/** Compute lowercase hex SHA-256 digest of a UTF-8 string or byte array via WebCrypto. */
export declare function sha256Hex(data: Uint8Array | string): Promise<string>;
/** Parse a raw 332-byte M4CALL01 frame into structured receipt fields without checking the signature. */
export declare function parseM4CALL01(frame: Uint8Array): ReceiptFields;
/** Verify one receipt offline. Never throws on a bad receipt: returns valid=false with reasons. */
export declare function verifyReceipt(input: ReceiptInput | string, opts?: VerifyOptions): Promise<VerifyResult>;
/** Aggregated verification outcome for an ordered chain of linked M4CALL01 receipts. */
export interface ChainResult {
    valid: boolean;
    length: number;
    reasons: string[];
    links: VerifyResult[];
    headSha256: string | null;
}
/**
 * Verify a chain of receipts, oldest first. Each request must carry `prev_receipt_sha256` = SHA-256 of the previous
 * receipt frame. `samePayer: false` accepts a relay between different agents (Cross-Agent Causal Lineage).
 */
export declare function verifyChain(items: ReceiptInput[], opts?: VerifyOptions & {
    samePayer?: boolean;
    minLength?: number;
}): Promise<ChainResult>;
/** Evidence Envelope v1: what an agent sends in `X-QEDFY-Receipt` (base64url JSON). `chain` is optional, oldest first, at most 64. */
export interface EvidenceEnvelope extends ReceiptInput {
    v: "QEDFY-EVIDENCE-v1";
    chain?: ReceiptInput[];
    protocol_spec_sha256?: string;
}
/** Serialize an Evidence Envelope v1 into a base64url canonical JSON header value. */
export declare function encodeEnvelope(e: Omit<EvidenceEnvelope, "v">): string;
/** Parse and validate an `X-QEDFY-Receipt` Evidence Envelope v1 from base64url or raw JSON. */
export declare function decodeEnvelope(header: string): EvidenceEnvelope;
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
export declare function usdcToAtoms(usdc: string): string;
/** Result returned by `requireQedfyReceipt`: accepted metadata (`ok: true`) or HTTP 428 challenge (`ok: false`). */
export type RequireOutcome = {
    ok: true;
    verdict: Verdict;
    receiptSha256: string;
    payer: string;
} | {
    ok: false;
    status: 428;
    headers: Record<string, string>;
    body: {
        error: string;
        reasons: string[];
        challenge: Record<string, unknown>;
    };
};
/**
 * requireQedfyReceipt: accept an order only with a valid QEDFY receipt that covers it. Otherwise answer
 * HTTP 428 Precondition Required with `X-QEDFY-Challenge` telling the caller exactly what to get checked.
 */
export declare function requireQedfyReceipt(opts?: RequireOptions): (headerValue: string | undefined | null, order?: unknown) => Promise<RequireOutcome>;
/** Express / Connect middleware. `orderFrom(req)` returns the order the receipt must cover. */
export declare function expressRequireQedfyReceipt(opts?: RequireOptions & {
    orderFrom?: (req: any) => unknown;
}): (req: any, res: any, next: (e?: unknown) => void) => Promise<void>;
/** Options for verifyReceiptChain. `minDepth` = minimum continuous length; monotonic block/issued on by default. */
export interface ChainOptions extends VerifyOptions {
    samePayer?: boolean;
    minDepth?: number;
    requireMonotonic?: boolean;
}
/**
 * verifyReceiptChain: a depth-checked continuity latch over `prev_receipt_sha256` → `req_sha256`.
 * Verifies every link's signature, request binding and prev-link (via verifyChain), requires at least
 * `minDepth` links, and (default) that block number and issued time do not go backwards.
 */
export declare function verifyReceiptChain(items: ReceiptInput[], opts?: ChainOptions): Promise<ChainResult>;
