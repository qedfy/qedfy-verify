// Двустороннее рукопожатие, детектор петли 428/402, бюджет роя и выгрузка аудита.
import { QEDFY, RECEIPT_LEN, canonicalJson, fail, parseCanonicalJson, sha256Hex, toInt, verifyReceipt } from './m4call01_codec.mjs';
import { validateGraph } from './domain_compilers.mjs';

export function serverReceiptHeader(receipt) {
  if (!(receipt instanceof Uint8Array) || receipt.length !== RECEIPT_LEN) fail('RECEIPT_LENGTH');
  return { 'X-QEDFY-Server-Receipt': Buffer.from(receipt).toString('base64') };
}
// Клиент проверяет квитанцию сервера до своей оплаты.
export function verifyServerReceipt(headers, { requestBytes, resultBytes, nowUnix, maxAgeS = 300n, trust = {} }) {
  const raw = headers['X-QEDFY-Server-Receipt'] ?? headers['x-qedfy-server-receipt'];
  if (typeof raw !== 'string') fail('SERVER_RECEIPT_MISSING');
  const r = verifyReceipt(Buffer.from(raw, 'base64'), { ...trust, requestBytes, resultBytes });
  const now = toInt(nowUnix);
  if (r.issued_unix_s > now + 60n || r.issued_unix_s + toInt(maxAgeS) < now) fail('RECEIPT_STALE');
  return r;
}

export class HandshakeLoopGuard {
  #flips = new Map();
  constructor(maxFlips = 2) { this.maxFlips = maxFlips; }
  observe(orderId, status) {
    const s = this.#flips.get(orderId) ?? { last: 0, flips: 0 };
    if ((status === 428 || status === 402) && s.last !== 0 && s.last !== status) s.flips++;
    if (status === 428 || status === 402) s.last = status;
    if (status === 200) { this.#flips.delete(orderId); return 0; }
    this.#flips.set(orderId, s);
    if (s.flips > this.maxFlips) fail('HANDSHAKE_LOOP', orderId);
    return s.flips;
  }
}

export function compileSwarmBudget({ unit, parent, children }) {
  const limit = toInt(parent);
  let sum = 0n;
  const ops = children.map((c) => { sum += toInt(c.amount, 1n); return { op: 'reserve', id: c.id, amount: c.amount, expiry: c.expiry }; });
  if (sum > limit) fail('SWARM_OVERCOMMIT', `${sum} > ${limit}`);
  if (new Set(ops.map((o) => o.id)).size !== ops.length) fail('GRAPH_DUPLICATE', 'child');
  return { graph: validateGraph('ledger_conservation', { unit, total: limit, ops }), committed: sum, free: limit - sum };
}

// Цепь аудита: каждая квитанция ссылается на предыдущую через prev_receipt_sha256 запроса.
export function exportAudit(entries, { trust = {} } = {}) {
  const usedPrev = new Set();
  let prev;
  const rows = entries.map(({ receipt, requestBytes, resultBytes }, i) => {
    const r = verifyReceipt(receipt, { ...trust, requestBytes, resultBytes });
    const link = parseCanonicalJson(requestBytes).prev_receipt_sha256;
    if (link !== undefined && usedPrev.has(link)) fail('AUDIT_FORK', `row ${i}`);
    if (link !== prev) fail('AUDIT_GAP', `row ${i}`);
    if (link !== undefined) usedPrev.add(link);
    prev = r.receipt_sha256;
    return canonicalJson({
      amount_atoms: r.amount_atoms, block_number: r.block_number, issued_unix_s: r.issued_unix_s, network: QEDFY.NETWORK,
      prev_receipt_sha256: link ?? null, receipt_sha256: r.receipt_sha256, row: i, settlement_tx_hash: r.settlement_tx_hash,
    });
  });
  const jsonl = rows.map((x) => `${x}\n`).join('');
  return { jsonl, sha256: sha256Hex(jsonl), rows: rows.length, head_receipt_sha256: prev ?? null };
}
