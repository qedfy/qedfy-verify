# API reference — @qedfy/verify

Generated from the published type declarations / source. Every exported symbol is listed with its signature and doc comment.

## `index.d.ts`

### `QEDFY_NODE_KEYS`

Issuer Key Ring. The live node key; a rotation adds keys here only via a signed KeyRotationCert (planned).

```ts
export declare const QEDFY_NODE_KEYS: readonly string[];
```

### `QEDFY_NODE_URL`

Default direct Intel TDX enclave endpoint for QEDFY M4CALL01 calls.

```ts
export declare const QEDFY_NODE_URL: string;
```

### `BASE_CHAIN_ID`

Base mainnet EVM chain ID (8453).

```ts
export declare const BASE_CHAIN_ID: number;
```

### `RECEIPT_BYTES`

Fixed byte length of a binary M4CALL01 receipt frame (268-byte body + 64-byte Ed25519 signature).

```ts
export declare const RECEIPT_BYTES: number;
```

### `MAX_CHAIN`

Maximum number of linked receipts accepted in a single chain or Evidence Envelope.

```ts
export declare const MAX_CHAIN: number;
```

### `Verdict`

Enclave decision encoded in an M4CALL01 receipt.

```ts
export type Verdict = "ALLOW" | "BLOCK" | "INVALID";
```

### `ReceiptFields`

Decoded fields extracted from a 332-byte M4CALL01 receipt frame.

```ts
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
```

### `VerifyOptions`

Verification constraints for checking an M4CALL01 receipt offline.

```ts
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
```

### `ReceiptInput`

Receipt payload with optional request and result objects for SHA-256 binding verification.

```ts
export interface ReceiptInput {
    receipt_hex: string;
    request?: string | object;
    result?: string | object;
}
```

### `VerifyResult`

Outcome of offline M4CALL01 receipt verification.

```ts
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
```

### `hexToBytes`

Decode a hex string (with or without `0x` prefix) into a `Uint8Array`.

```ts
export declare function hexToBytes(h: string): Uint8Array;
```

### `bytesToHex`

Encode a `Uint8Array` into a lowercase hex string without `0x` prefix.

```ts
export declare function bytesToHex(b: Uint8Array): string;
```

### `canonical`

Canonical JSON exactly as the node hashes it: sorted keys, no spaces, non-ASCII escaped.

```ts
export declare function canonical(x: unknown): string;
```

### `sha256Hex`

Compute lowercase hex SHA-256 digest of a UTF-8 string or byte array via WebCrypto.

```ts
export declare function sha256Hex(data: Uint8Array | string): Promise<string>;
```

### `parseM4CALL01`

Parse a raw 332-byte M4CALL01 frame into structured receipt fields without checking the signature.

```ts
export declare function parseM4CALL01(frame: Uint8Array): ReceiptFields;
```

### `verifyReceipt`

Verify one receipt offline. Never throws on a bad receipt: returns valid=false with reasons.

```ts
export declare function verifyReceipt(input: ReceiptInput | string, opts?: VerifyOptions): Promise<VerifyResult>;
```

### `ChainResult`

Aggregated verification outcome for an ordered chain of linked M4CALL01 receipts.

```ts
export interface ChainResult {
    valid: boolean;
    length: number;
    reasons: string[];
    links: VerifyResult[];
    headSha256: string | null;
}
```

### `verifyChain`

Verify a chain of receipts, oldest first. Each request must carry `prev_receipt_sha256` = SHA-256 of the previous receipt frame. `samePayer: false` accepts a relay between different agents (Cross-Agent Causal Lineage).

```ts
export declare function verifyChain(items: ReceiptInput[], opts?: VerifyOptions & {
    samePayer?: boolean;
    minLength?: number;
}): Promise<ChainResult>;
```

### `EvidenceEnvelope`

Evidence Envelope v1: what an agent sends in `X-QEDFY-Receipt` (base64url JSON). `chain` is optional, oldest first, at most 64.

```ts
export interface EvidenceEnvelope extends ReceiptInput {
    v: "QEDFY-EVIDENCE-v1";
    chain?: ReceiptInput[];
    protocol_spec_sha256?: string;
}
```

### `encodeEnvelope`

Serialize an Evidence Envelope v1 into a base64url canonical JSON header value.

```ts
export declare function encodeEnvelope(e: Omit<EvidenceEnvelope, "v">): string;
```

### `decodeEnvelope`

Parse and validate an `X-QEDFY-Receipt` Evidence Envelope v1 from base64url or raw JSON.

```ts
export declare function decodeEnvelope(header: string): EvidenceEnvelope;
```

### `RequireOptions`

Options of the receiving-side lock.

```ts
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
```

### `RequireOutcome`

Result returned by `requireQedfyReceipt`: accepted metadata (`ok: true`) or HTTP 428 challenge (`ok: false`).

```ts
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
```

### `requireQedfyReceipt`

requireQedfyReceipt: accept an order only with a valid QEDFY receipt that covers it. Otherwise answer HTTP 428 Precondition Required with `X-QEDFY-Challenge` telling the caller exactly what to get checked.

```ts
export declare function requireQedfyReceipt(opts?: RequireOptions): (headerValue: string | undefined | null, order?: unknown) => Promise<RequireOutcome>;
```

### `expressRequireQedfyReceipt`

Express / Connect middleware. `orderFrom(req)` returns the order the receipt must cover.

```ts
export declare function expressRequireQedfyReceipt(opts?: RequireOptions & {
    orderFrom?: (req: any) => unknown;
}): (req: any, res: any, next: (e?: unknown) => void) => Promise<void>;
```

### `ChainOptions`

Options for verifyReceiptChain. `minDepth` = minimum continuous length; monotonic block/issued on by default.

```ts
export interface ChainOptions extends VerifyOptions {
    samePayer?: boolean;
    minDepth?: number;
    requireMonotonic?: boolean;
}
```

### `verifyReceiptChain`

verifyReceiptChain: a depth-checked continuity latch over `prev_receipt_sha256` → `req_sha256`. Verifies every link's signature, request binding and prev-link (via verifyChain), requires at least `minDepth` links, and (default) that block number and issued time do not go backwards.

```ts
export declare function verifyReceiptChain(items: ReceiptInput[], opts?: ChainOptions): Promise<ChainResult>;
```
