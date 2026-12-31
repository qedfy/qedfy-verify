# Changelog — qedfy-verify

All notable changes to this project. Versions follow [Semantic Versioning](https://semver.org/). Releases are published to npm (@qedfy/verify) and JSR from version tags by GitHub Actions with OIDC provenance.

## Unreleased

## 0.1.6 — 2027-01-01
- `recovery_protocol` (QEDFY-RECOVERY-v1) in every 428 X-QEDFY-Challenge: 428 -> 402 -> M4CALL01 -> retry, gateway https://api.qedfy.com/v1/call, issuer, price_atoms; existing fields unchanged; `usdcToAtoms`, `QEDFY_CALL_URL`
- `@qedfy/verify/turnstile`: receiver-side 428 turnstile from the golden vault byte-for-byte (own-policy graph, client graph refused, 422 receiver floor, 409 replay, freshness), QuotaGate + LiteLLM / Envoy ext_authz / MCP adapters, bilateral handshake, 428<->402 loop guard, swarm budget, audit export
- test: verify016.test.mjs (8 acceptance tests; 4 of them fail on 0.1.5 by design)
- test: property-based fuzz tests with fast-check (thousands of random and adversarial inputs per CI run; fail-closed invariants)
- ci: CodeQL (SAST), Dependabot, pin all actions by SHA, least-privilege token
- ci(scorecard): pin scorecard-action v2.5.0 by SHA (image moved to ghcr.io), allow manual run
- docs: FAQ, API reference and troubleshooting for agents and developers; star call-out in README
- chore: context7.json ownership file; DeepWiki and OpenSSF Scorecard badges; Scorecard workflow

## 0.1.5 — 2026-12-27
- First release through npm Trusted Publishing (OIDC, provenance)

## 0.1.4 — 2026-12-27
- Npm package with Trusted Publishing (OIDC) alongside JSR

## 0.1.3 — 2026-12-25
- Complete JSDoc coverage and OIDC provenance release

## 0.1.1 — 2026-12-23
- JSR, AGENTS.md, explicit types

## 0.1.0 — 2026-12-23
- Initial release

Security fixes, if any, are listed under the release that contains them. Report vulnerabilities privately: https://github.com/qedfy/.github/blob/main/SECURITY.md
