// Property-based fuzz tests (fast-check): thousands of random, malformed and adversarial inputs per run.
// Invariant: a receipt is valid ONLY if it is byte-for-byte the one the trusted node signed.
import test from 'node:test'; import assert from 'node:assert/strict'; import fs from 'node:fs';
import fc from 'fast-check';
import * as Q from '../dist/esm/index.js';
const block = JSON.parse(fs.readFileSync(new URL('./first-block.json', import.meta.url)));
const fb = { receipt_hex: block.receipt_hex, request: block.request, result: block.result };
const RUNS = Number(process.env.FUZZ_RUNS || 2000);

test('fuzz: arbitrary strings never verify and never throw', async () => {
  await fc.assert(fc.asyncProperty(fc.string({ maxLength: 800 }), async (s) => {
    const r = await Q.verifyReceipt(s); assert.equal(r.valid, false);
  }), { numRuns: RUNS });
});

test('fuzz: random 332-byte frames never verify', async () => {
  await fc.assert(fc.asyncProperty(fc.uint8Array({ minLength: 332, maxLength: 332 }), async (b) => {
    const r = await Q.verifyReceipt(Q.bytesToHex(b)); assert.equal(r.valid, false);
  }), { numRuns: RUNS });
});

test('fuzz: any single-byte change of a real mainnet receipt is rejected', async () => {
  const frame = Q.hexToBytes(fb.receipt_hex);
  await fc.assert(fc.asyncProperty(fc.integer({ min: 0, max: 331 }), fc.integer({ min: 1, max: 255 }), async (i, x) => {
    const t = frame.slice(); t[i] ^= x;
    const r = await Q.verifyReceipt({ ...fb, receipt_hex: Q.bytesToHex(t) }); assert.equal(r.valid, false);
  }), { numRuns: RUNS });
});

test('fuzz: a real receipt never covers a different request or result', async () => {
  await fc.assert(fc.asyncProperty(fc.string({ minLength: 1, maxLength: 300 }), async (s) => {
    fc.pre(s !== fb.request && s !== Q.canonical(fb.result));
    assert.equal((await Q.verifyReceipt({ ...fb, request: s })).valid, false);
    assert.equal((await Q.verifyReceipt({ ...fb, result: s })).valid, false);
  }), { numRuns: RUNS });
});

const intJson = fc.letrec((t) => ({
  v: fc.oneof({ depthSize: 'small' }, fc.constant(null), fc.boolean(), fc.maxSafeInteger(), fc.string({ maxLength: 12 }), fc.array(t('v'), { maxLength: 4 }), fc.dictionary(fc.string({ maxLength: 8 }), t('v'), { maxKeys: 4 })),
})).v;

test('fuzz: canonical() is deterministic, key-order independent and stable on re-parse (integer JSON)', () => {
  fc.assert(fc.property(fc.dictionary(fc.string({ maxLength: 8 }), intJson, { maxKeys: 6 }), (o) => {
    const rev = Object.fromEntries(Object.entries(o).reverse());
    assert.equal(Q.canonical(o), Q.canonical(rev));
    assert.equal(Q.canonical(JSON.parse(Q.canonical(o))), Q.canonical(o));
  }), { numRuns: RUNS });
});

test('fuzz: canonical() rejects every non-integer or unsafe number (no silent float rounding)', () => {
  fc.assert(fc.property(fc.double({ noNaN: false }), (x) => {
    fc.pre(!Number.isSafeInteger(x));
    assert.throws(() => Q.canonical({ a: [x] }));
  }), { numRuns: RUNS });
});
