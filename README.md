# @qedfy/verify

Offline verification of QEDFY receipts. Zero dependencies (WebCrypto Ed25519: Node ≥ 20, browsers, Deno, Bun).

```bash
npx jsr add @qedfy/verify            # JSR
npm install github:qedfy/qedfy-verify   # or straight from GitHub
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
