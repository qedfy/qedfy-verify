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

## Documentation

- [FAQ](docs/FAQ.md) — what QEDFY checks, price, verdicts, receipts, “signed once, never twice”
- [API reference](docs/API.md) — every exported function, type and option
- [Troubleshooting](docs/TROUBLESHOOTING.md) — every error message and what to do
- Spec for agents: https://qedfy.com/llms-full.txt · OpenAPI: https://qedfy.com/openapi.json
