# DEPLOYMENT_ASSURANCE — what each topology actually guarantees

| Property | Embedded (library) | Sidecar / proxy | Gateway (shared) | Host-enforced (net/OS + boundary) |
|---|---|---|---|---|
| Bypass resistance | LOW — in-process; compromised agent process = bypass | MEDIUM — separate process; localhost trust | MEDIUM-HIGH — network boundary; needs mTLS + network policy | HIGH — OS/net policy + boundary; strongest |
| Network enforcement | none | optional egress proxy | yes (central egress) | yes (firewall + IDS) |
| Process isolation | none | yes | yes | yes + sandbox |
| Credential protection | LOW — keys in-process | MEDIUM — broker sidecar | MEDIUM — central broker + rotation | HIGH — HSM/KMS + short-lived |
| Data-flow assurance | narrowing+filter in-process | same + independent logs | same + central audit | same + packet-level |
| Effect assurance | ledger volatile (restart loses idempotency) | ledger per-sidecar; needs durable store | central durable ledger required | central durable + fencing |
| Receipt trust | local key; verify offline | sidecar key; rotation via kid | central key + transparency log (future) | same + HSM signing |

Rules:
- NEVER claim gateway assurance for an embedded deployment.
- Production side effects REQUIRE durable `EffectLedger` (`core/effects.ts::DurableEffectStore`) + `RECOVERY_REQUIRED` runbook.
- Direct DB/API access MUST be revoked or the boundary is advisory only (see `docs/security/trust-boundaries.md`).
- `boundary doctor` checks topology assumptions; `docs/security/LIMITATIONS.md` is the normative guarantee list.
