# Agent Enforcement Boundary: Python SDK (Beta)

Zero-dependency Python `>= 3.10` runtime enforcing data-plane authorization, AST-gated SQL narrowing (`simple-select-v2`), dot-path PII filtering and masking, IPv4/IPv6 CIDR SSRF defense, capability attenuation, pre-execution idempotency, and HMAC-SHA256 receipt hash-chains.

## Install

```bash
pip install -e .
```

## Quick Test

```bash
python -m unittest discover -s tests -v
python boundary_sdk/__init__.py
```

## Scope Notes

- Uses only Python standard library modules (`dependencies = []`).
- Receipts use symmetric HMAC-SHA256 in the beta Python runtime; Ed25519 asymmetric approval tokens, DNS-rebinding lookups, and persistent file stores are currently TypeScript-only.
- See the root repository documentation at https://github.com/manoj-ck2008/agent-enforcement-boundary for full architecture and security invariants.
