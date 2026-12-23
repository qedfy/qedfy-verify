import { test } from "node:test";
import assert from "node:assert";
import { readFileSync } from "node:fs";
import { verifyReceiptChain, verifyReceipt, canonical } from "../dist/esm/index.js";

const NODE = "ad284d1b606fcef165989ade94f4ad4c62bcb0f303b9d1dec7b42fe2ec10a660";
const fx = (n) => JSON.parse(readFileSync(new URL("./fixtures/" + n, import.meta.url), "utf8"));
const enc = new TextEncoder();
const toHex = (b) => Array.from(b, (v) => v.toString(16).padStart(2, "0")).join("");
const sha = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

async function synth(sk, request, block, issued) {
  const body = new Uint8Array(268);
  body.set(enc.encode("M4-CALL-v1"), 0);
  new DataView(body.buffer).setBigUint64(16, 8453n, false);
  body.set((await sha(enc.encode(canonical(request)))).slice(0, 32), 56);
  body.set(Uint8Array.from([0x7b,0xe2,0xe8,0xdf,0x9b,0x7d,0xa4,0xf7,0x03,0x62,0xb4,0xbe,0x39,0x14,0xe7,0x22,0x9c,0x88,0x40,0x60]), 120);
  new DataView(body.buffer).setBigUint64(172, BigInt(block), false);
  new DataView(body.buffer).setBigUint64(212, 250000n, false);
  new DataView(body.buffer).setBigUint64(220, BigInt(issued), false);
  body[228] = 1; body[229] = 1;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, sk, body));
  const f = new Uint8Array(332); f.set(body, 0); f.set(sig, 268);
  return toHex(f);
}

test("synthetic chain: depth 2 valid, depth 3 too short, broken link and wrong order rejected", async () => {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pub = toHex(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)));
  const req1 = { kind: "ledger_conservation", graph: { unit: "USDC_micro", total: 100, ops: [] } };
  const f1 = await synth(kp.privateKey, req1, 100, 1000);
  const prev = toHex(await sha(Uint8Array.from(f1.match(/../g).map((h) => parseInt(h, 16)))));
  const req2 = { kind: "time_reserve_netting", graph: { unit: "USDC_micro", reserve: 100, floor: 10, scenarios: [[20]] }, prev_receipt_sha256: prev };
  const f2 = await synth(kp.privateKey, req2, 200, 1100);
  const items = [{ receipt_hex: f1, request: req1 }, { receipt_hex: f2, request: req2 }];
  assert.ok((await verifyReceiptChain(items, { minDepth: 2, trustedKeys: [pub] })).valid);
  assert.ok(!(await verifyReceiptChain(items, { minDepth: 3, trustedKeys: [pub] })).valid);
  assert.ok(!(await verifyReceiptChain([items[0], { receipt_hex: f2, request: { ...req2, prev_receipt_sha256: "00".repeat(32) } }], { trustedKeys: [pub] })).valid);
  assert.ok(!(await verifyReceiptChain([items[1], items[0]], { trustedKeys: [pub] })).valid);
});

test("real mainnet receipts: 01 verifies with its request, 02 signature + ALLOW + ordering", async () => {
  const j1 = fx("01.json"), j2 = fx("02.json");
  const r1 = await verifyReceipt({ receipt_hex: j1.receipt_hex, request: j1.request });
  assert.strictEqual(r1.valid, true); assert.strictEqual(r1.signer, NODE); assert.strictEqual(r1.verdict, "ALLOW");
  const r2 = await verifyReceipt({ receipt_hex: j2.receipt_hex });
  assert.strictEqual(r2.signer, NODE); assert.strictEqual(r2.verdict, "ALLOW");
  assert.ok(r2.fields.block > r1.fields.block && r1.fields.payer === r2.fields.payer);
  // Full strict chain of the real pair 01→02 needs request_02 (the 02 file has no "request" field).
});
