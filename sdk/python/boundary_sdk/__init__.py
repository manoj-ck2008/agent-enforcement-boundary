"""Python SDK (v0.2): real helpers over engine shapes — evaluate, narrow, filter, attenuate, verify.

Maturity: EXPERIMENTAL — semantics mirror core/; contract tests in tests/sdk_contract.test.ts (TS) + python -m boundary_sdk.selftest.
"""
from __future__ import annotations
import hashlib, json, re
from dataclasses import dataclass

CLASS_ORDER = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED", "SECRET"]

def canonical(v) -> str:
    if v is None or not isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=True, separators=(",", ":"))
    if isinstance(v, list):
        return "[" + ",".join(canonical(x) for x in v) + "]"
    return "{" + ",".join(f"{json.dumps(k)}:{canonical(v[k])}" for k in sorted(v)) + "}"

def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()

def policy_hash(policy: dict) -> str:
    return sha256_hex(canonical(policy))

def _matches(rule: dict, req: dict) -> bool:
    if rule.get("principal") not in (None, "*", req.get("principal", {}).get("id")):
        return False
    if rule.get("operation") not in (None, "*", req.get("operation")):
        return False
    when = rule.get("when", {}) or {}
    if when.get("purpose") and when["purpose"] != req.get("purpose"):
        return False
    if when.get("classification_lte") and req.get("classification"):
        order = {c: i for i, c in enumerate(CLASS_ORDER)}
        if order.get(req["classification"], 9) > order.get(when["classification_lte"], 9):
            return False
    return True

def evaluate(policy: dict, req: dict) -> dict:
    matched, unmatched, permit = [], [], None
    for r in policy.get("rules", []):
        if _matches(r, req):
            matched.append(r["id"])
            if not r.get("permit"):
                return {"decision": "DENY", "matched": matched, "unmatched": unmatched,
                        "reason": f"forbid rule {r['id']} matched (forbid-wins)"}
            if permit is None:
                permit = r
        else:
            unmatched.append(r["id"])
    if permit is None:
        return {"decision": "DENY", "matched": matched, "unmatched": unmatched,
                "reason": "default-deny: no permit rule matched (I1)"}
    if permit.get("require_approval"):
        return {"decision": "REQUIRE_APPROVAL", "matched": matched, "unmatched": unmatched,
                "approval_required": True, "reason": f"permit rule {permit['id']} requires approval"}
    if permit.get("transform"):
        return {"decision": "TRANSFORM", "matched": matched, "unmatched": unmatched,
                "transformations": permit["transform"], "reason": f"permit rule {permit['id']} matched"}
    return {"decision": "ALLOW", "matched": matched, "unmatched": unmatched, "reason": f"permit rule {permit['id']} matched"}

def narrow_select(sql: str, allowed_fields: list[str], max_rows: int, tenant_value: str | None = None) -> dict:
    upper = sql.upper()
    for token in ("UNION", "JOIN"):
        if re.search(rf"\b{token}\b", upper):
            raise ValueError(f"refusing: forbidden construct {token}")
    if re.search(r"\(\s*SELECT\b", upper):
        raise ValueError("refusing: sub-SELECT")
    m = re.match(r"^\s*SELECT\s+(.+?)\s+FROM\s+([A-Za-z_][\w.]*)\s*(WHERE\s+(.+?))?\s*(LIMIT\s+(\d+))?\s*;?\s*$", sql, re.S | re.I)
    if not m:
        raise ValueError("refusing: only simple SELECT supported")
    raw, table, where, _w, _l, lim = m.groups()
    fields = [f.strip() for f in raw.split(",")] if raw.strip() != "*" else list(allowed_fields)
    removed = [f for f in ([raw] if raw.strip() == "*" else fields) if f == "*" or f not in set(allowed_fields)]
    kept = [f for f in fields if f in set(allowed_fields)]
    if not kept:
        raise ValueError("DENY: no allowed fields remain")
    limit = min(int(lim) if lim else max_rows, max_rows)
    # F28: quote-escape parity with core/transform.ts ('' doubling). Demo-side only.
    safe_tenant = (tenant_value or "").replace("'", "''")
    pred = f"tenant = '{safe_tenant}'" if tenant_value else ""
    eff_where = f"({where}) AND {pred}" if where and pred else (where or pred)
    eff = f"SELECT {', '.join(kept)} FROM {table}" + (f" WHERE {eff_where}" if eff_where else "") + f" LIMIT {limit}"
    return {"effective_sql": eff, "removed_fields": removed}

MAX_FILTER_DEPTH = 32

def _filter_value(v, allowed: set, depth: int):
    if isinstance(v, list):
        return [_filter_value(e, allowed, depth) for e in v]
    if not isinstance(v, dict):
        return v
    if depth >= MAX_FILTER_DEPTH:
        return None  # stripped: over-deep subtree MUST NOT cross (fail-closed)
    out = {}
    for k, val in v.items():
        if k not in allowed:
            continue
        fv = _filter_value(val, allowed, depth + 1)
        if fv is not None:
            out[k] = fv
    return out

def filter_rows(rows: list[dict], allowed_fields: list[str]) -> list[dict]:
    """Recursive parity with core/transform.ts: allowlist at every depth, arrays mapped."""
    allowed = set(allowed_fields)
    out = []
    for r in rows:
        if not isinstance(r, dict):
            out.append({})
            continue
        out.append(_filter_value(r, allowed, 0))
    return out

def is_attenuated(child: dict, parent: dict) -> bool:
    cf, pf = set(child.get("constraints", {}).get("allowed_fields", []) or []), set(parent.get("constraints", {}).get("allowed_fields", []) or [])
    if cf and pf and not cf.issubset(pf):
        return False
    if cf and not pf:
        pass
    if not cf and pf:
        return False
    order = {c: i for i, c in enumerate(CLASS_ORDER)}
    if order.get(child.get("data_policy", {}).get("maximum_classification", "SECRET"), 9) > order.get(parent.get("data_policy", {}).get("maximum_classification", "SECRET"), 9):
        return False
    if child.get("constraints", {}).get("max_rows", 10**9) > parent.get("constraints", {}).get("max_rows", 10**9):
        return False
    cd, pd = (child.get("egress", {}) or {}).get("allowed_destinations"), (parent.get("egress", {}) or {}).get("allowed_destinations")
    if cd and pd and not set(cd).issubset(set(pd)):
        return False
    if cd and not pd:
        return False
    return True

def check_receipt_shape(receipt: dict) -> bool:
    """F29: STRUCTURAL check only — presence of required fields. This is NOT a
    signature verification (no Ed25519 here). For cryptographic proof use the
    TypeScript `verifyReceipt` or `boundary verify`. NEVER treat True as verified."""
    required = ["receipt_version", "action_id", "principal", "policy_hash", "input_hash", "output_hash", "signature"]
    return all(k in receipt for k in required)

def verify_receipt_offline(receipt: dict) -> bool:
    """DEPRECATED alias for check_receipt_shape. Kept for compat; the old name
    falsely implied cryptographic verification. Do not use in new code."""
    return check_receipt_shape(receipt)

def selftest() -> None:
    pol = {"policy_version": "t", "rules": [{"id": "a", "permit": True, "principal": "support-agent", "operation": "customer.search"}]}
    assert evaluate(pol, {"principal": {"id": "support-agent"}, "operation": "customer.search"})["decision"] == "ALLOW"
    assert evaluate(pol, {"principal": {"id": "x"}, "operation": "customer.search"})["decision"] == "DENY"
    assert narrow_select("SELECT * FROM customers;", ["id"], 5)["effective_sql"].startswith("SELECT id")
    assert filter_rows([{"id": 1, "ssn": "x"}], ["id"]) == [{"id": 1}]
    assert filter_rows([{"id": 1, "profile": {"name": "a", "ssn": "x"}}], ["id", "profile", "name"]) == [{"id": 1, "profile": {"name": "a"}}]
    assert filter_rows([{"id": 1, "tags": [{"name": "a", "ssn": 1}]}], ["id", "tags", "name"]) == [{"id": 1, "tags": [{"name": "a"}]}]
    print("boundary_sdk selftest PASS")

if __name__ == "__main__":
    selftest()
