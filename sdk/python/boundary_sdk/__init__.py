"""Python SDK (v0.1): capability + receipt verification helpers, engine via subprocess/HTTP in later versions."""
from __future__ import annotations
import hashlib, json

CLASS_ORDER = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED", "SECRET"]

def canonical(v) -> str:
    if v is None or not isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=True, separators=(",", ":"))
    if isinstance(v, list):
        return "[" + ",".join(canonical(x) for x in v) + "]"
    return "{" + ",".join(f"{json.dumps(k)}:{canonical(v[k])}" for k in sorted(v)) + "}"

def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()

def is_attenuated(child: dict, parent: dict) -> bool:
    cf, pf = set(child.get("constraints", {}).get("allowed_fields", []) or []), set(parent.get("constraints", {}).get("allowed_fields", []) or [])
    if cf and pf and not cf.issubset(pf):
        return False
    order = {c: i for i, c in enumerate(CLASS_ORDER)}
    if order.get(child.get("data_policy", {}).get("maximum_classification", "SECRET"), 9) > order.get(parent.get("data_policy", {}).get("maximum_classification", "SECRET"), 9):
        return False
    return (child.get("constraints", {}).get("max_rows", 10**9) <= parent.get("constraints", {}).get("max_rows", 10**9))
