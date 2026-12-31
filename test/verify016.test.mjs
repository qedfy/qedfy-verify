// @qedfy/verify 0.1.6 — приёмка: блок recovery_protocol в 428 и турникет из сейфа. Без сети и без ключей.
import test from 'node:test';
import assert from 'node:assert/strict';

const PKG = new URL('../', import.meta.url);
const V = await import(new URL('dist/esm/index.js', PKG));
const T = await import(new URL('turnstile/index.mjs', PKG));
const challengeOf = (out) => JSON.parse(out.headers['X-QEDFY-Challenge']);

test('1. 428: recovery_protocol 428 -> 402 -> M4CALL01 -> retry, точные поля', async () => {
  const out = await V.requireQedfyReceipt()(undefined);
  assert.equal(out.status, 428);
  const rp = challengeOf(out).recovery_protocol;
  assert.deepEqual(rp, {
    v: 'QEDFY-RECOVERY-v1', flow: ['428', '402', 'M4CALL01', 'retry'], gateway: 'https://api.qedfy.com/v1/call',
    direct: V.QEDFY_NODE_URL + '/v1/call', issuer: 'ad284d1b606fcef165989ade94f4ad4c62bcb0f303b9d1dec7b42fe2ec10a660',
    price_atoms: '250000', network: 'eip155:8453', pay_for: 'your own order request', retry_header: 'X-QEDFY-Receipt', required_verdict: 'ALLOW',
  });
  assert.deepEqual(out.body.challenge.recovery_protocol, rp);
});
test('2. прежние поля вызова не тронуты (совместимость с guard fetchWithQedfy428)', async () => {
  const c = challengeOf(await V.requireQedfyReceipt()(undefined));
  assert.equal(c.v, 'QEDFY-CHALLENGE-v1'); assert.equal(c.node_url, V.QEDFY_NODE_URL + '/v1/call');
  assert.equal(c.price_usdc, '0.25'); assert.equal(c.required_verdict, 'ALLOW'); assert.deepEqual(c.trusted_keys, [...V.QEDFY_NODE_KEYS]);
  assert.equal(c.header, 'X-QEDFY-Receipt (Evidence Envelope v1)');
});
test('3. с expectedRequest: платить за canonical_request; своя цена и ключ попадают в блок', async () => {
  const chk = V.requireQedfyReceipt({ expectedRequest: (o) => ({ kind: 'backing_roots', graph: o }), priceUsdc: '1.5', trustedKeys: ['ab'.repeat(32)], requireVerdict: 'BLOCK' });
  const c = challengeOf(await chk(undefined, { a: 1 }));
  assert.equal(c.recovery_protocol.pay_for, 'canonical_request'); assert.equal(typeof c.canonical_request, 'string');
  assert.deepEqual([c.recovery_protocol.price_atoms, c.recovery_protocol.issuer, c.recovery_protocol.required_verdict], ['1500000', 'ab'.repeat(32), 'BLOCK']);
});
test('4. usdcToAtoms: точная десятичная арифметика без float; кривая цена — блок без цены, но 428 остаётся', async () => {
  for (const [u, a] of [['0.25', '250000'], ['1', '1000000'], ['0.000001', '1'], ['12.5', '12500000']]) assert.equal(V.usdcToAtoms(u), a);
  for (const bad of ['0', '0.0000001', '-1', '1e3', '.5', ' 1', '0.25 ', 'abc', '']) assert.throws(() => V.usdcToAtoms(bad));
  const out = await V.requireQedfyReceipt({ priceUsdc: 'free' })(undefined);
  assert.equal(out.status, 428); assert.equal(challengeOf(out).recovery_protocol.price_atoms, null);
  assert.equal(V.QEDFY_CALL_URL, 'https://api.qedfy.com/v1/call');
});
test('5. express-обёртка отдаёт 428 с тем же блоком', async () => {
  const res = { h: {}, st: 0, body: null, status(s) { this.st = s; return this; }, setHeader(k, v) { this.h[k] = v; }, json(b) { this.body = b; } };
  await V.expressRequireQedfyReceipt()({ headers: {} }, res, () => { throw new Error('next() без квитанции'); });
  assert.equal(res.st, 428); assert.equal(JSON.parse(res.h['X-QEDFY-Challenge']).recovery_protocol.gateway, 'https://api.qedfy.com/v1/call');
});

// ---------- турникет сейфа ----------
const policy = { unit: 'USDC_micro', reserve: 5000000n, floor: 1000000n };
test('6. турникет: граф из своего резерва и пола, вызов только через api., платёж на Safe', () => {
  const r = new T.Turnstile({ policy }).handle({ order: { id: 'order-7', amount: 1500000n }, nowUnix: 1798000000n });
  assert.deepEqual([r.status, r.code], [428, 'PROOF_REQUIRED']);
  const c = T.parseCanonicalJson(Buffer.from(r.headers['X-QEDFY-Challenge'], 'base64url'));
  assert.deepEqual({ ...c.request.graph }, { unit: 'USDC_micro', reserve: 5000000n, floor: 1000000n, scenarios: [[1500000n]] });
  assert.deepEqual([c.call_url, c.amount_atoms, c.safe_check_url], ['https://api.qedfy.com/v1/call', 250000n, 'https://api.qedfy.com/v1/gate/safe-check']);
  assert.equal(c.pay_to.toLowerCase(), '0x06ff39b10ac09d48f391aadec277b6e093676826');
  assert.equal(c.request_sha256, T.sha256Hex(r.requestBytes));
});
test('7. турникет: граф клиента — 400, пробой пола — 422 до оплаты, дробь — отказ', () => {
  const t = new T.Turnstile({ policy });
  assert.deepEqual(t.handle({ order: { id: 'x', amount: 1n, graph: {} }, nowUnix: 1n }), { status: 400, code: 'CLIENT_GRAPH_REJECTED' });
  assert.deepEqual(t.handle({ order: { id: 'x', amount: 4000001n }, nowUnix: 1n }), { status: 422, code: 'RECEIVER_FLOOR' });
  assert.equal(t.handle({ order: { id: 'x', amount: 1.5 }, nowUnix: 1n }).code, 'INT_FLOAT');
});
test('8. петля 428 <-> 402 обрывается; квоты LiteLLM / MCP списываются атомарно', () => {
  const g = new T.HandshakeLoopGuard();
  for (const s of [428, 402, 200]) g.observe('a', s);
  for (const s of [428, 402, 428]) g.observe('a', s);
  assert.throws(() => g.observe('a', 402), (e) => e.code === 'HANDSHAKE_LOOP');
  const q = new T.QuotaGate({ USDC_micro: 10n, token_budget: 100n, tool_call_quota: 1n });
  assert.deepEqual(T.mcpFirewall(q, { method: 'tools/call' }), { allow: true });
  assert.equal(T.mcpFirewall(q, { method: 'tools/call' }).allow, false);
  assert.equal(T.liteLlmPreCall(q, { input_tokens: 60n, max_tokens: 50n }).status, 429);
  assert.equal(q.left.token_budget, 100n);
});
