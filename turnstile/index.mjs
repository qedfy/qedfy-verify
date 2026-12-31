// @qedfy/verify/turnstile — receiver-side HTTP 428 turnstile from the QEDFY golden vault, shipped byte-for-byte
// (see turnstile/VAULT.sha256). The challenge graph is built from the receiver's OWN policy (reserve, floor) and the
// order amount — a client-supplied graph is refused; an order below the receiver floor gets 422 before anyone pays;
// a receipt is accepted once (409 on replay) and only while fresh. Also: quota gate (LiteLLM / Envoy ext_authz / MCP),
// bilateral handshake (X-QEDFY-Server-Receipt), 428<->402 loop guard, swarm budget, audit export. Node >= 20.
export { LIMITS, findCycle, validateGraph, buildRequest, turnstileGraph, buildTurnstileChallenge, Turnstile, QuotaGate,
  liteLlmPreCall, envoyExtAuthz, mcpFirewall, buildApiCatalog, validateApiCatalog } from './domain_compilers.mjs';
export { serverReceiptHeader, verifyServerReceipt, HandshakeLoopGuard, compileSwarmBudget, exportAudit } from './handshake_swarm.mjs';
export { QEDFY, M4Error, verifyReceipt, decodeReceipt, canonicalJson, parseCanonicalJson, sha256Hex } from './m4call01_codec.mjs';
