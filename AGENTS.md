# @qedfy/verify — instructions for coding agents

Install (pick one; the npmjs.com package is not published yet):
- `npx jsr add @qedfy/verify`
- `npm install github:qedfy/qedfy-verify`

Zero dependencies, offline. Node ≥ 20, browsers, Deno, Bun.

Verify a receipt:
```js
import { verifyReceipt } from "@qedfy/verify";
const r = await verifyReceipt({ receipt_hex, request, result }); // r.valid, r.verdict ("ALLOW" | "BLOCK" | "INVALID"), r.reasons
```

Accept an incoming order only with a receipt that covers it (server side, HTTP 428 otherwise):
```js
import { expressRequireQedfyReceipt } from "@qedfy/verify";
app.post("/orders", expressRequireQedfyReceipt({ orderFrom: (req) => req.body, maxAgeSec: 600,
  expectedRequest: (o) => ({ kind: "time_reserve_netting", graph: { unit: "USDC_micro", reserve: o.reserve, floor: o.floor, scenarios: [[o.amount]] } }) }), handler);
```

Rules:
- Without a valid receipt the server answers **428** with `X-QEDFY-Challenge` (node URL, price 0.25 USDC, `expected_req_sha256`, canonical request). The client pays only after rebuilding that request from its own order and getting the same hash.
- Automatic payment of a 428 challenge on the client is **not** in this version.
- Two live request kinds: `time_reserve_netting` `{unit, reserve, floor, scenarios}` and `backing_roots` `{unit, nodes, roots, demands, edges}`; unit `USDC_micro`, integers only. Limits: 100 nodes, 9,900 edges, 32 scenarios of up to 100 steps.
- Trusted node key: `ad284d1b606fcef165989ade94f4ad4c62bcb0f303b9d1dec7b42fe2ec10a660`.
- A receipt is a signed result for the numbers supplied: not permission to execute, not proof of solvency, not proof the numbers are true.

## QEDFY install (one-liners)
- MCP (agents): `claude mcp add qedfy -- uvx qedfy-mcp`
- Python verify: `pip install qedfy-verify`
- JS verify (JSR): `npx jsr add @qedfy/verify` · guard: `npx jsr add @qedfy/guard`
- Framework adapters: `qedfyGuardAgentKitAction` (Coinbase AgentKit), `qedfyElizaAction` / `qedfyLangGraphTool` (ElizaOS / LangGraph)
- Receiving-side input lock: `expressRequireQedfyReceipt` (JS) / `verify_qedfy_header` (Py)
Non-custodial: 0.25 USDC per check via the K8-r2 enclave, straight to the Treasury Safe. No custody, no hidden steps.
