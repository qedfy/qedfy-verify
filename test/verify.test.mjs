import test from 'node:test'; import assert from 'node:assert/strict'; import fs from 'node:fs'; import { createRequire } from 'node:module';
import * as Q from '../dist/esm/index.js';
const require = createRequire(import.meta.url); const QC = require('../dist/cjs/index.js');
const block = JSON.parse(fs.readFileSync(new URL('./first-block.json', import.meta.url)));
const allow = JSON.parse(fs.readFileSync(new URL('./backing-allow.json', import.meta.url)));
const fb = { receipt_hex: block.receipt_hex, request: block.request, result: block.result };

test('real mainnet BLOCK receipt verifies with the live node key (ESM and CJS)', async () => {
  for (const M of [Q, QC]) {
    const r = await M.verifyReceipt(fb, { expectedAmountAtoms: 250000 });
    assert.equal(r.valid, true, r.reasons.join(';')); assert.equal(r.verdict, 'BLOCK'); assert.equal(r.signer, M.QEDFY_NODE_KEYS[0]);
    assert.equal(r.receiptSha256, '8a84fb89542a3fd74df4865f4c19308ed733375d50a2ba40ca2e6303c7643459');
    assert.equal(r.fields.tx, '0x3909802fff087cb4f41a5c93dea490899a153c6dcb2f0ba8b3a83c9481866ded'); assert.equal(r.fields.block, 74153057);
  }
});
test('real backing_roots ALLOW receipt verifies', async () => {
  const r = await Q.verifyReceipt(allow); assert.equal(r.valid, true, r.reasons.join(';')); assert.equal(r.verdict, 'ALLOW');
});
test('tampering, wrong key, wrong request are rejected', async () => {
  const t = fb.receipt_hex.slice(0, 460) + (fb.receipt_hex[460] === 'f' ? '0' : 'f') + fb.receipt_hex.slice(461);
  assert.equal((await Q.verifyReceipt({ ...fb, receipt_hex: t })).valid, false);
  assert.equal((await Q.verifyReceipt(fb, { trustedKeys: ['11'.repeat(32)] })).valid, false);
  assert.equal((await Q.verifyReceipt({ ...fb, request: fb.request.replace('90000000000', '30000000000') })).requestMatches, false);
  assert.equal((await Q.verifyReceipt('deadbeef')).valid, false);
  assert.equal((await Q.verifyReceipt(fb, { maxAgeSec: 60, now: 1798020984 + 61 })).valid, false);
});
test('envelope round trip and requireQedfyReceipt: 428 without receipt, 428 on BLOCK, ok on ALLOW bound to the order', async () => {
  const lock = Q.requireQedfyReceipt({ expectedRequest: (o) => JSON.parse(allow.request) });
  const no = await lock(undefined, {}); assert.equal(no.ok, false); assert.equal(no.status, 428);
  const ch = JSON.parse(no.headers['X-QEDFY-Challenge']); assert.equal(ch.expected_req_sha256, Q.parseM4CALL01(Q.hexToBytes(allow.receipt_hex)).reqSha256);
  const okr = await lock(Q.encodeEnvelope(allow), {}); assert.equal(okr.ok, true, JSON.stringify(okr));
  const blk = await Q.requireQedfyReceipt()(Q.encodeEnvelope(fb)); assert.equal(blk.ok, false); assert.ok(blk.body.reasons.some((x) => x.includes('BLOCK')));
  const other = await Q.requireQedfyReceipt({ expectedRequest: () => JSON.parse(fb.request) })(Q.encodeEnvelope(allow), {}); assert.equal(other.ok, false);
  assert.equal(Q.decodeEnvelope(Q.encodeEnvelope(fb)).receipt_hex, fb.receipt_hex);
});
test('chain needs prev_receipt_sha256 links', async () => {
  const c = await Q.verifyChain([fb, allow], { samePayer: false }); assert.equal(c.valid, false); assert.ok(c.reasons.some((x) => x.includes('prev_receipt_sha256')));
  const one = await Q.verifyChain([fb]); assert.equal(one.valid, true); assert.equal(one.headSha256, '8a84fb89542a3fd74df4865f4c19308ed733375d50a2ba40ca2e6303c7643459');
});
test('canonical matches the node bytes', () => {
  assert.equal(Q.canonical(JSON.parse(fb.request)), fb.request);
  assert.throws(() => Q.canonical({ a: 1.5 }));
});
test('express middleware answers 428', async () => {
  const mw = Q.expressRequireQedfyReceipt(); const res = { h: {}, status(s) { this.s = s; return this; }, setHeader(k, v) { this.h[k] = v; }, json(b) { this.b = b; } };
  await mw({ headers: {} }, res, () => assert.fail('next')); assert.equal(res.s, 428); assert.ok(res.h['X-QEDFY-Challenge']);
});
