# Troubleshooting — @qedfy/verify

## Common situations

| What you see | What it means | What to do |
|---|---|---|
| `402 Payment Required` on the first call | Normal: the node returns its x402 offer (price, network, asset, payee). | Let the client sign once and send `PAYMENT-SIGNATURE`. Nothing is charged until you sign. |
| `unexpected payment terms (nothing charged)` / offer refused | The offer's network, asset, recipient or price did not match what the client accepts. | Nothing was paid. Check you are talking to the QEDFY node; raise the price cap only if you intend to. |
| `202` / `payment_state: pending` / `pending: true` | The payment is on Base and waiting for confirmations. | Call again with the **same input**: the client re-sends the same payment. Never sign a new one. |
| `502` / `503` / `504` or a dropped connection after signing | Transport problem; the payment may still settle. | The client re-sends the same signature (to `fallbackUrl` if set). If it still fails: wait and re-send the same payment, do not re-sign. |
| `no receipt (… payment signed once, NOT re-signed)` | The client gave up waiting for a receipt. | Do not sign a new payment for this request. Retry later with the same input; contact 402@qedfy.com with the payer address if a charge has no receipt. |
| `receipt check failed: …` | The receipt did not verify (key, request hash, result hash, payer or amount). | Do not execute. Make sure `trustedKeys` contains `ad284d1b…0a660` and you pass the exact request that was paid for. |
| `QEDFY preflight: …` / `qedfy_validate` errors | The request breaks the public input rules (unit, integers, ids, limits). | Fix the input; this check is free and nothing was charged. |
| Verdict `BLOCK` | The invariant fails for your numbers. | Do not execute. Use `max_safe_payout` (client-computed) or reduce the outflow and check again. |
| Verdict `INVALID` | The node could not evaluate the request as submitted. | Treat as BLOCK and fix the input. |
| `HTTP 428` + `X-QEDFY-Challenge` from a counterparty | The receiving service requires a QEDFY receipt covering this order. | Rebuild the request from your own order, compare the hash with `expected_req_sha256`, then pay and replay with `X-QEDFY-Receipt`. |
| `paid-check budget reached` / `QEDFY_MAX_PAID_CALLS` | A local spending cap stopped further paid calls. | Raise the cap deliberately or start a new process/options object. |
| Insufficient USDC on the fee-payer | The authorization cannot settle. | Top up the separate fee-payer wallet with a little USDC on Base (no ETH needed). |

## Exact messages from this package

These are the messages this package can return, taken from the source. Messages that start with or mention *nothing paid / nothing charged* were produced **before** any payment was signed.

- `integers only (no floats, |x| < 2^53 in JS)`
- `WebCrypto not available (Node >= 20 required)`
- `M4CALL01 is 332 bytes; got`
- `not an M4CALL01 receipt`
- `unknown verdict byte`
- `not a QEDFY Evidence Envelope v1`
- `chain: at most`
