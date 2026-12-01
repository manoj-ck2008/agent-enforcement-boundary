# Domain Context & Ubiquitous Language

All modules, adapters, tests, and documentation in `agent-enforcement-boundary` adhere to the following domain terms and invariants.

## 1. Domain Glossary

| Term | Definition | Module / Seam |
| :--- | :--- | :--- |
| **Principal** | Validated caller identity (`agent`, `human`, `service`, `tool`), tenant scope, and delegation lineage. | `core/identity.ts` |
| **Capability Contract** | Closed-world, canonical-hashable authority grant emitted by policy evaluation (`constraints`, `data_policy`, `egress`, `effects`, `temporal`, `rate`, `approval`). | `core/capability.ts` |
| **Enforcement Engine** | Deterministic state machine coordinator (`BoundaryEngine`) driving every request from `RECEIVED` through `RECEIPTED` or a fail-closed terminal error state. | `core/engine.ts` |
| **Select AST Narrower** | Zero-dependency SQL lexer, recursive-descent `SELECT` AST parser, three-valued tautology/constant prover, and canonical serializer (`simple-select-v2`). | `core/sql-ast.ts`, `core/transform.ts` |
| **Path Filter** | Recursive object/array projector supporting exact dot-paths (`profile.name`), wildcards (`profile.*`), deterministic masking (`mask_fields`), and prototype-pollution guards. | `core/transform.ts` |
| **Egress Gate** | IPv4/IPv6 CIDR parser, DNS-rebinding resolver (`resolveAndCheckSsrf`), manual redirect-hop validator, header sanitizer, and destination allowlist verifier. | `core/net.ts`, `adapters/http.ts` |
| **Effect Ledger** | Pre-execution idempotency reservation store, payload-fingerprint conflict detector, concurrent in-flight lock, and atomic snapshot persistence. | `core/effects.ts` |
| **Approval Token** | Single-use, time-bounded, Ed25519-signed human authorization proof bound to the exact request `input_hash` and `policy_hash`. | `core/approval.ts` |
| **Receipt Chain** | Hash-linked (`prev_receipt_hash`, `sequence`), Ed25519-signed execution proofs verifiable offline via `verifyReceiptChain`. | `core/receipts.ts` |

## 2. Core Security Invariants (`I1`-`I8`)

- **I1 (Default Deny):** Unmatched requests deny by default (`default_deny: true`), and null capabilities never execute.
- **I2 (Non-Expanding Narrowing):** SQL projection fields and row limits are strictly subsets of capability constraints (`narrowed <= allowed`). Unparseable or unsafe SQL fails closed (`TransformationError`).
- **I3 (Monotonic Delegation Attenuation):** Child capabilities may narrow parent fields, row caps, classification ceilings, egress destinations, temporal windows, scopes, and rate limits, never widen them.
- **I4 (Sink & Egress Safety):** Outbound HTTP requests require explicit `egress.allowed_destinations` unless explicitly opted out, and data labeled above the destination/sink ceiling is blocked (`DataPolicyError`).
- **I5 (Cryptographic Approval Binding):** Rules with `require_approval: true` block until presented with a valid, unexpired, unconsumed Ed25519 `ApprovalToken` matching the exact request payload hash.
- **I6 (Receipt Integrity & Continuity):** Every permitted execution emits a canonical SHA-256 + Ed25519 signed receipt linked to the previous receipt hash (`prev_receipt_hash`).
- **I7 (State Machine Integrity):** Terminal states never transition; `COMMITTED` and `RECEIPTED` cannot be reached without traversing validation, transformation, filtering, and effect gates.
- **I8 (Fail Closed):** Invalid config, invalid identity, unknown classification, corrupt effect snapshots, and policy errors reject execution rather than failing open.
