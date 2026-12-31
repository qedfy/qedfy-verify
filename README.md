# @qedfy/verify

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/qedfy/qedfy-verify) [![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/qedfy/qedfy-verify/badge)](https://scorecard.dev/viewer/?uri=github.com/qedfy/qedfy-verify)

⭐ **If QEDFY is useful to you, please star this repository** — it helps other agent builders find it. Try a receipt check in your browser: https://qedfy.com/verify.html

Offline verification of QEDFY receipts. Zero dependencies (WebCrypto Ed25519: Node ≥ 20, browsers, Deno, Bun).

```bash
npm install @qedfy/verify             # npm
npx jsr add @qedfy/verify             # JSR
```

```js
import { verifyReceipt, verifyChain, requireQedfyReceipt, expressRequireQedfyReceipt } from "@qedfy/verify";

const r = await verifyReceipt({ receipt_hex, request, result });   // valid, verdict, signer, fields, reasons
```

- **M4CALL01** (332 bytes): Ed25519 signature over the first 268 bytes by the node key `ad284d1b606fcef165989ade94f4ad4c62bcb0f303b9d1dec7b42fe2ec10a660`, bound to the request hash, result hash, payer, payment transaction, block, amount and time.
- **Issuer key ring**: `trustedKeys` (default: the live node key). Key rotation via a signed rotation certificate is planned.
- **Chains**: `verifyChain(items)` checks `prev_receipt_sha256` links (at most 64). `samePayer: false` accepts a relay between agents.
- **Evidence Envelope v1**: `encodeEnvelope` / `decodeEnvelope` for the `X-QEDFY-Receipt` header.

## Accept orders only with a receipt

```js
app.post("/orders", expressRequireQedfyReceipt({
  orderFrom: (req) => req.body,
  expectedRequest: (order) => ({ kind: "time_reserve_netting",
    graph: { unit: "USDC_micro", reserve: order.reserve, floor: order.floor, scenarios: [[order.amount]] } }),
  maxAgeSec: 600,
}), handler);
```

Without a valid receipt that covers *this* order the server answers **HTTP 428** with `X-QEDFY-Challenge` (node URL, price, `expected_req_sha256`, the canonical request). A client should pay only after rebuilding that request from its own order and getting the same hash.

A receipt is a signed result for the numbers supplied: not permission to execute, not proof of solvency, not proof the numbers are true. Live demo: https://qedfy.com/verify.html · Terms: https://qedfy.com/terms.html · MIT

## Input lock for pools & task-markets (Require X-QEDFY-Receipt / HTTP 428)
A pool, exchange or task-market accepts an order only when it carries a valid ALLOW receipt bound to that order; otherwise it returns HTTP 428 so the caller pays for a check and retries:

    import express from "express";
    import { expressRequireQedfyReceipt } from "@qedfy/verify";
    const app = express(); app.use(express.json());
    app.post("/orders", expressRequireQedfyReceipt({
      orderFrom: (req) => req.body,
      expectedRequest: (o) => ({ kind: "time_reserve_netting", graph: { unit: "USDC_micro", reserve: o.reserve, floor: o.floor, scenarios: [[o.payout]] } }),
      requireUpstreamChain: 1,
    }), (req, res) => res.json({ accepted: true }));

No receipt → 428 + `X-QEDFY-Challenge`. Verified ALLOW bound to the order → your handler runs. Non-custodial: the 0.25 USDC check fee goes to the node, never to this server.

## 0.1.6: recovery block and receiver turnstile

**`recovery_protocol` in every 428.** `requireQedfyReceipt` (and the Express wrapper) now add a typed block to `X-QEDFY-Challenge`, so an agent can pass the door unattended (`428 -> 402 -> M4CALL01 -> retry`):

```json
{ "v": "QEDFY-RECOVERY-v1", "flow": ["428","402","M4CALL01","retry"], "gateway": "https://api.qedfy.com/v1/call",
  "direct": "<node_url>", "issuer": "ad284d1b…", "price_atoms": "250000", "network": "eip155:8453",
  "pay_for": "canonical_request", "retry_header": "X-QEDFY-Receipt", "required_verdict": "ALLOW" }
```

All existing challenge fields are unchanged. `usdcToAtoms("0.25") === "250000"` uses exact decimal arithmetic.

**`@qedfy/verify/turnstile`** contains the receiver-side gate from the QEDFY golden vault, shipped byte for byte. The SHA-256 of each file is listed in `turnstile/VAULT.sha256`. Node 20 or later is required.
- The challenge graph is built from **your own** reserve and floor plus the order amount. A graph sent by the client is refused (400).
- An order that would break your floor gets 422 before anyone pays.
- A receipt is accepted once (409 on replay), and only while it is fresh.
- The module also includes:
  - an atomic three-unit `QuotaGate` with adapters for LiteLLM pre-call, Envoy `ext_authz` and an MCP firewall;
  - the bilateral handshake (`X-QEDFY-Server-Receipt`);
  - the 428↔402 `HandshakeLoopGuard`;
  - swarm budget compilation and audit export.

```js
import { Turnstile } from "@qedfy/verify/turnstile";
const gate = new Turnstile({ policy: { unit: "USDC_micro", reserve: 5_000_000n, floor: 1_000_000n } });
const r = gate.handle({ order: { id: "order-7", amount: 1_500_000n }, receipt, resultBytes, nowUnix: BigInt(Math.floor(Date.now() / 1000)) });
// r.status: 428 (with X-QEDFY-Challenge) | 200 | 409 replay | 422 floor | 400 shape
```

## Documentation

- [FAQ](docs/FAQ.md) — what QEDFY checks, price, verdicts, receipts, “signed once, never twice”
- [API reference](docs/API.md) — every exported function, type and option
- [Troubleshooting](docs/TROUBLESHOOTING.md) — every error message and what to do
- Spec for agents: https://qedfy.com/llms-full.txt · OpenAPI: https://qedfy.com/openapi.json
