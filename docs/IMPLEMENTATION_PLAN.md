# MASTER IMPLEMENTATION PLAN — path to true prod (v0.4 → v1.0)

Source: `DEEP_DIVE_AUDIT_V04.md` (every P0 item traces to a finding ID). Status key: DONE (this turn) · NEXT · LATER.

## P0 — enforcement integrity (v0.4.0, DONE this turn)

| Item | Finding | Work | Acceptance |
|---|---|---|---|
| V04-01 | F01,F02,F24 | Temporal-subset fix; resource/operation/scope/rate narrowing in `isAttenuated`; human `delegated_from` | widening-delegation + pivot tests; old tests green |
| V04-02 | F03,F25,F26 | SSRF literal-loopback block (`localhost`, `0.0.0.0`, `::1`, IPv4 decimal/octal/hex, IPv6 loopback); thread `allowPrivate`; deny auth headers; document DNS/fetch residual | bypass-variant tests; LIMITATIONS residual noted |
| V04-03 | F04 | `execute(req, rows, rowLabels)`; session = max(request, rows) | mislabeled-row test denies; compat (default = request label) |
| V04-04 | F05,F24,F27 | Engine DENY on null capability; `validatePolicy` strict shapes; explicit `rule.effects` + fallback lint | `on_error=allow` executes nothing; shape tests |
| V04-05 | F06 | `rule.egress.allowed_destinations` plumbed + enforced (explicit lists narrow; undefined = sink-only) | allowlist + default tests; spec updated |
| V04-06 | F07 | Generalized literal-tautology detector after OR | `1=1`, `'a'='a'`, `2=2`, `TRUE` denied; legit OR (`status='a' OR status='b'`) passes |
| V04-07 | F08,F09,F10 | CANCELLED whitelist; RECEIVED→INVALID; classification allowlist in NORMALIZED + audit; `rank` throws `PolicyError` | transition + invalid-label tests; audit assertions |
| V04-08 | F11 | `verifyReceipt` strict-by-default on missing expiry (+ explicit opt-out) | missing-expiry INVALID test |
| V04-09 | F11–F12 | MCP sha256 idempotency; tenant/purpose validation | collision + smuggling tests |
| V04-10 | F13 | A2A requires both tenants (default-deny widen) | skip-attempt test denies |
| V04-11 | F14–F16,F31,F32 | doctor gitignore-hygiene check; loud keygen + 0600; usage exit-2 + full help; demo/wrap honesty | CLI behavior tests (where harnessable) + manual matrix |
| V04-12 | F17,F28,F29 | TS full adapter exports; python tenant escape + `check_receipt_shape` alias | parity tests; selftest green |
| V04-13 | F18,F30 | Conformance asserts `BoundaryError` codes; bench counter IDs | no false-PASS (poison a case to prove FAIL) |
| V04-14 | F19 | Audit event on every engine transition | transition emits event with from/to/ids |
| V04-15 | F22,F23 | Wire `markUncertain` into mid-flight-duplicate branch; declassify record-only spec | recovery-path test |
| V04-16 | D-stub/D-stale | 6 stub specs → DRAFT+; staleness sweep (README, SECURITY_REVIEW, RELEASE_READINESS, BENCHMARK_REPORT, CHANGELOG, SECURITY.md, THREAT_MODEL, METHODOLOGY links, LICENSE full text, CI pinning) | doc-inventory re-audit: zero STUB specs, zero stale counts |

## P1 — adversarial depth (v0.5, NEXT)

Concurrency/TOCTOU suite · failure-injection (signer/DB/timeout/crash/stale-policy) · fuzz harness + corpus (10 surfaces, CI minutes) · DNS-SSRF live + redirect-chain tests · residual adapter hardening (tool-substitution, reconnect, credential broker design) · API surface (OpenAPI + server) · SDK publishable packaging + cross-SDK vector fixtures · migration/drift tooling · OPERATIONS/TROUBLESHOOTING/CLI/SDK/INTEGRATIONS docs.

## P2 — platform (v0.6–v0.9, LATER)

Console (13 views, forensic-first) · Cedar import behind provider interface · multi-dialect/multi-backend adapters · K8s manifests + deployment automation · SBOM/provenance/signing in release pipeline.

## P3 — release (v1.0)

External conformance runner · third-party audit · frozen protocol specs + compat guarantees. Gate: §156 (blocking=0, suites green, clean-room PASS, bench gate PASS, docs validated, packages verified).

## Dependencies

V04-05 before A2A egress tests · V04-07 before audit-emission tests · V04-16 specs before P1 API design · P1 fuzz before P2 dialect expansion (correctness tests first).
