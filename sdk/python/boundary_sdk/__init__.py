"""Python SDK (v1.0): full-parity runtime enforcing data-plane authorization,
AST-gated SQL narrowing, dot-path PII filtering, CIDR SSRF defense,
pre-execution effect idempotency, and signed receipts.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import urlparse

if __package__:
    from .sql_ast import narrow_select, parse_select_ast, serialize_select_ast  # noqa: F401
else:
    from sql_ast import narrow_select, parse_select_ast, serialize_select_ast  # type: ignore[import-not-found] # noqa: F401

CLASS_ORDER = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED", "SECRET"]
MAX_FILTER_DEPTH = 32
FORBIDDEN_PROTO_KEYS = {"__proto__", "constructor", "prototype"}
METADATA_HOSTS = {
    "169.254.169.254",
    "169.254.170.2",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
}


def canonical(v: Any) -> str:
    if v is None or not isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=True, separators=(",", ":"))
    if isinstance(v, list):
        return "[" + ",".join(canonical(x) for x in v) + "]"
    return "{" + ",".join(f"{json.dumps(k)}:{canonical(v[k])}" for k in sorted(v)) + "}"


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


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
                return {
                    "decision": "DENY",
                    "matched": matched,
                    "unmatched": unmatched,
                    "reason": f"forbid rule {r['id']} matched (forbid-wins)",
                }
            if permit is None:
                permit = r
        else:
            unmatched.append(r["id"])
    if permit is None:
        return {
            "decision": "DENY",
            "matched": matched,
            "unmatched": unmatched,
            "reason": "default-deny: no permit rule matched (I1)",
        }
    if permit.get("require_approval"):
        return {
            "decision": "REQUIRE_APPROVAL",
            "matched": matched,
            "unmatched": unmatched,
            "approval_required": True,
            "rule": permit,
            "reason": f"permit rule {permit['id']} requires approval",
        }
    if permit.get("transform"):
        return {
            "decision": "TRANSFORM",
            "matched": matched,
            "unmatched": unmatched,
            "transformations": permit["transform"],
            "rule": permit,
            "reason": f"permit rule {permit['id']} matched",
        }
    return {
        "decision": "ALLOW",
        "matched": matched,
        "unmatched": unmatched,
        "rule": permit,
        "reason": f"permit rule {permit['id']} matched",
    }


def _compile_allowlist(allowed_fields: list[str], mask_fields: list[str] | None, mask_value: str) -> dict:
    bare_set: set[str] = set()
    exact_paths: set[str] = set()
    container_prefixes: set[str] = set()
    wildcard_prefixes: list[str] = []
    has_dot = False

    for raw in allowed_fields:
        clean = raw.replace("[]", "")
        if "." in clean:
            has_dot = True
            if clean.endswith(".*"):
                base = clean[:-2]
                wildcard_prefixes.append(base)
                parts = base.split(".")
                for i in range(1, len(parts) + 1):
                    container_prefixes.add(".".join(parts[:i]))
            else:
                exact_paths.add(clean)
                parts = clean.split(".")
                for i in range(1, len(parts)):
                    container_prefixes.add(".".join(parts[:i]))
        else:
            bare_set.add(clean)

    mask_exact = {m.replace("[]", "") for m in (mask_fields or []) if "." in m}
    mask_bare = {m.replace("[]", "") for m in (mask_fields or []) if "." not in m}
    return {
        "mask_only": False,
        "has_dot": has_dot,
        "bare": bare_set,
        "exact": exact_paths,
        "containers": container_prefixes,
        "wildcards": wildcard_prefixes,
        "mask_exact": mask_exact,
        "mask_bare": mask_bare,
        "mask_value": mask_value,
    }


def _contains_dicts_deep(arr: list) -> bool:
    for item in arr:
        if isinstance(item, dict):
            return True
        if isinstance(item, list) and _contains_dicts_deep(item):
            return True
    return False


def _is_path_allowed(path: str, key: str, depth: int, is_container: bool, cfg: dict) -> bool:
    if not cfg["has_dot"]:
        return key in cfg["bare"]
    if path in cfg["exact"]:
        return True
    if depth == 0 and key in cfg["bare"]:
        return True
    for wp in cfg["wildcards"]:
        if path == wp or path.startswith(f"{wp}."):
            return True
    if is_container and path in cfg["containers"]:
        return True
    return False


def _filter_value(v: Any, cfg: dict, depth: int, path: str) -> Any:
    if isinstance(v, list):
        return [_filter_value(e, cfg, depth, path) for e in v]
    if not isinstance(v, dict):
        return v
    if depth >= MAX_FILTER_DEPTH:
        return None
    out = {}
    for k, val in v.items():
        if k in FORBIDDEN_PROTO_KEYS:
            continue
        p = f"{path}.{k}" if path else k
        if not cfg["mask_only"]:
            is_container = isinstance(val, dict) or (isinstance(val, list) and _contains_dicts_deep(val))
            if not _is_path_allowed(p, k, depth, is_container, cfg):
                continue
        if p in cfg["mask_exact"] or k in cfg["mask_bare"]:
            out[k] = cfg["mask_value"]
            continue
        fv = _filter_value(val, cfg, depth + 1, p)
        if fv is not None or (cfg["mask_only"] and val is None):
            out[k] = fv
    return out


def filter_rows(
    rows: list[dict],
    allowed_fields: list[str],
    *,
    mask_fields: list[str] | None = None,
    mask_value: str = "[REDACTED]",
) -> list[dict]:
    """Dot-path and wildcard recursive filtering with field masking and proto-pollution guard."""
    cfg = _compile_allowlist(allowed_fields, mask_fields, mask_value)
    out = []
    for r in rows:
        if not isinstance(r, dict):
            out.append({})
            continue
        out.append(_filter_value(r, cfg, 0, ""))
    return out


def _parse_ipv4_literal(host: str) -> ipaddress.IPv4Address | None:
    if not re.match(r"^(\d+|0x[0-9a-f]+|0[0-7]*)(\.(\d+|0x[0-9a-f]+|0[0-7]*)){0,3}$", host, re.I):
        return None
    parts = host.split(".")
    vals: list[int] = []
    for p in parts:
        if p.lower().startswith("0x"):
            vals.append(int(p, 16))
        elif len(p) > 1 and p.startswith("0"):
            if not re.match(r"^[0-7]+$", p):
                return None
            vals.append(int(p, 8))
        else:
            vals.append(int(p, 10))
    if len(vals) == 1:
        ip_int = vals[0]
        if ip_int > 0xFFFFFFFF:
            return None
    elif len(vals) == 2:
        if vals[0] > 0xFF or vals[1] > 0xFFFFFF:
            return None
        ip_int = (vals[0] << 24) | vals[1]
    elif len(vals) == 3:
        if vals[0] > 0xFF or vals[1] > 0xFF or vals[2] > 0xFFFF:
            return None
        ip_int = (vals[0] << 24) | (vals[1] << 16) | vals[2]
    else:
        if any(v > 0xFF for v in vals):
            return None
        ip_int = (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
    return ipaddress.IPv4Address(ip_int)


def _is_blocked_ipv4(ip: ipaddress.IPv4Address, allow_private: bool) -> bool:
    if ip in ipaddress.ip_network("169.254.0.0/16") or str(ip) == "100.100.100.200":
        return True
    if allow_private:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or ip in ipaddress.ip_network("100.64.0.0/10")
        or ip in ipaddress.ip_network("198.18.0.0/15")
    )


def check_ssrf(url: str, allow_private: bool = False) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"URL scheme denied: {parsed.scheme}")
    if parsed.username or parsed.password:
        raise ValueError("SSRF denied: credentials in URL")
    host = (parsed.hostname or "").lower().split("%")[0].strip("[]").rstrip(".")
    if not host:
        raise ValueError("SSRF denied: missing host")
    if host in METADATA_HOSTS or host.endswith(".internal"):
        raise ValueError(f"SSRF denied: metadata/internal host {host}")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        if not allow_private:
            raise ValueError(f"SSRF denied: loopback/local host {host}")

    v4 = _parse_ipv4_literal(host)
    if v4 is not None:
        if _is_blocked_ipv4(v4, allow_private):
            raise ValueError(f"SSRF denied: reserved/private IPv4 {host}")
        return

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            if _is_blocked_ipv4(ip.ipv4_mapped, allow_private):
                raise ValueError(f"SSRF denied: IPv4-mapped IPv6 {host}")
            return
        if ip.sixtofour is not None and _is_blocked_ipv4(ip.sixtofour, allow_private):
            raise ValueError(f"SSRF denied: 6to4 IPv6 {host}")
        # NAT64 64:ff9b::/96
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if _is_blocked_ipv4(embedded, allow_private):
                raise ValueError(f"SSRF denied: NAT64 IPv6 {host}")
        if not allow_private and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            raise ValueError(f"SSRF denied: reserved/private IPv6 {host}")


def _parse_iso_ts(v: str | None) -> datetime | None:
    if not isinstance(v, str) or not v:
        return None
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def is_attenuated(child: dict, parent: dict) -> bool:
    c_constraints = child.get("constraints") or {}
    p_constraints = parent.get("constraints") or {}
    cf = set(c_constraints.get("allowed_fields") or [])
    pf = set(p_constraints.get("allowed_fields") or [])
    if cf and pf and not cf.issubset(pf):
        return False
    if not cf and pf:
        return False
    ct = {t.lower() for t in (c_constraints.get("allowed_tables") or [])}
    pt = {t.lower() for t in (p_constraints.get("allowed_tables") or [])}
    if c_constraints.get("allowed_tables") and p_constraints.get("allowed_tables"):
        if not ct.issubset(pt):
            return False
    elif not c_constraints.get("allowed_tables") and p_constraints.get("allowed_tables"):
        return False
    p_denied = {f.lower() for f in (p_constraints.get("denied_fields") or [])}
    c_denied = {f.lower() for f in (c_constraints.get("denied_fields") or [])}
    if not p_denied.issubset(c_denied):
        return False
    p_mask = {f.lower() for f in (p_constraints.get("mask_fields") or [])}
    c_mask = {f.lower() for f in (c_constraints.get("mask_fields") or [])}
    if not p_mask.issubset(c_mask):
        return False
    p_aff = p_constraints.get("allowed_filter_fields")
    c_aff = c_constraints.get("allowed_filter_fields")
    if p_aff is not None:
        if c_aff is None:
            return False
        if not {f.lower() for f in c_aff}.issubset({f.lower() for f in p_aff}):
            return False
    order = {c: i for i, c in enumerate(CLASS_ORDER)}
    if order.get((child.get("data_policy") or {}).get("maximum_classification", "SECRET"), 9) > order.get(
        (parent.get("data_policy") or {}).get("maximum_classification", "SECRET"), 9
    ):
        return False
    c_max_rows = c_constraints.get("max_rows")
    p_max_rows = p_constraints.get("max_rows")
    if (c_max_rows if c_max_rows is not None else 10**9) > (p_max_rows if p_max_rows is not None else 10**9):
        return False
    cd = (child.get("egress") or {}).get("allowed_destinations")
    pd = (parent.get("egress") or {}).get("allowed_destinations")
    if cd and pd and not set(cd).issubset(set(pd)):
        return False
    if cd and not pd:
        return False
    cp = (child.get("purpose") or {}).get("id")
    pp = (parent.get("purpose") or {}).get("id")
    if pp and cp != pp:
        return False
    # Temporal window attenuation
    ct_win = child.get("temporal") or {}
    pt_win = parent.get("temporal") or {}
    raw_cb = ct_win.get("not_before")
    raw_ca = ct_win.get("not_after")
    raw_pb = pt_win.get("not_before")
    raw_pa = pt_win.get("not_after")
    cb = _parse_iso_ts(raw_cb) if raw_cb else None
    ca = _parse_iso_ts(raw_ca) if raw_ca else None
    pb = _parse_iso_ts(raw_pb) if raw_pb else None
    pa = _parse_iso_ts(raw_pa) if raw_pa else None
    if (raw_cb and cb is None) or (raw_ca and ca is None) or (raw_pb and pb is None) or (raw_pa and pa is None):
        return False
    if pb is not None and (cb is None or cb < pb):
        return False
    if pa is not None and (ca is None or ca > pa):
        return False
    if cb is not None and ca is not None and cb > ca:
        return False
    # Resource, operation, scope, and rate attenuation
    cr = (child.get("resource") or {}).get("type")
    pr = (parent.get("resource") or {}).get("type")
    if pr and cr != pr:
        return False
    co = (child.get("operation") or {}).get("type")
    po = (parent.get("operation") or {}).get("type")
    if po and co != po:
        return False
    pscope = (parent.get("resource") or {}).get("scope") or {}
    cscope = (child.get("resource") or {}).get("scope") or {}
    for k, v in pscope.items():
        if k not in cscope or cscope[k] != v:
            return False
    crate = (child.get("rate") or {}).get("max_per_minute")
    prate = (parent.get("rate") or {}).get("max_per_minute")
    if prate is not None and (crate is None or crate > prate):
        return False
    return True


def check_receipt_shape(receipt: dict) -> bool:
    required = ["receipt_version", "action_id", "principal", "policy_hash", "input_hash", "output_hash", "signature"]
    return all(k in receipt for k in required)


def verify_receipt_offline(receipt: dict, *, secret: bytes | None = None) -> bool:
    """Verify HMAC-SHA256 receipt signature and expiry. Never returns True without a valid key."""
    if secret is None or not check_receipt_shape(receipt):
        return False
    sig = receipt.get("signature", "")
    unsigned = {k: v for k, v in receipt.items() if k not in ("signature", "sig_alg")}
    expected = base64.b64encode(
        hmac.new(secret, canonical(unsigned).encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")
    if not hmac.compare_digest(sig, expected):
        return False
    exp = _parse_iso_ts(receipt.get("expires_at"))
    if exp is None:
        return False
    return datetime.now(timezone.utc) <= exp


class Boundary:
    """High-level Python enforcement boundary mirroring TS createBoundary()."""

    def __init__(self, policy: dict, *, hmac_secret: bytes | None = None, allow_unlisted_http_egress: bool = False) -> None:
        self.policy = policy
        self.policy_hash = policy_hash(policy)
        self._secret = hmac_secret or os.urandom(32)
        self._allow_unlisted_http = allow_unlisted_http_egress
        self._effects: dict[str, dict] = {}
        self._sequence = 0
        self._last_receipt_hash: str | None = None

    def _sign_receipt(self, unsigned: dict) -> dict:
        payload = canonical(unsigned).encode("utf-8")
        sig = base64.b64encode(hmac.new(self._secret, payload, hashlib.sha256).digest()).decode("ascii")
        receipt = {**unsigned, "signature": sig, "sig_alg": "HMAC-SHA256"}
        self._sequence += 1
        self._last_receipt_hash = sha256_hex(canonical(receipt))
        return receipt

    def verify_receipt(self, receipt: dict) -> bool:
        return verify_receipt_offline(receipt, secret=self._secret)

    def _check_policy_and_effect(self, req: dict) -> tuple[dict, dict, str, dict | None]:
        ev = evaluate(self.policy, req)
        if ev["decision"] in ("DENY", "REQUIRE_APPROVAL"):
            raise ValueError(ev["reason"])
        rule = ev["rule"]
        eff_type = rule.get("effects", "READ")
        is_write = eff_type not in ("READ", "OBSERVE")
        eff_key = req.get("idempotency_key") or req["action_id"]
        fp = sha256_hex(canonical({
            "principal": req["principal"]["id"],
            "tenant": req["principal"].get("tenant", "default"),
            "resource": req["resource"],
            "operation": req["operation"],
            "sql": req.get("sql"),
            "args": req.get("args"),
        }))
        if is_write and eff_key in self._effects:
            rec = self._effects[eff_key]
            if rec["fingerprint"] != fp:
                raise ValueError(f"idempotency_key '{eff_key}' conflict: request payload mismatch")
            if rec["stage"] != "COMMITTED":
                raise ValueError(f"concurrent or incomplete effect state for '{eff_key}'")
            return ev, rule, eff_key, rec
        if is_write:
            self._effects[eff_key] = {"stage": "RESERVED", "fingerprint": fp, "effect_id": str(uuid.uuid4())}
        return ev, rule, eff_key, None

    def guard_tool(self, call: dict, handler: Callable[[dict], Any]) -> dict:
        req = {
            "action_id": f"mcp-{uuid.uuid4()}",
            "principal": {"type": "agent", "id": call["principal"], "tenant": call.get("tenant", "default")},
            "purpose": call.get("purpose"),
            "resource": "mcp-tool",
            "operation": call["tool"],
            "args": call.get("args") or {},
            "classification": call.get("classification", "INTERNAL"),
            "idempotency_key": call.get("idempotency_key"),
        }
        ev, rule, eff_key, replay = self._check_policy_and_effect(req)
        is_write = rule.get("effects", "READ") not in ("READ", "OBSERVE")
        if replay is not None:
            data = replay["cached_data"]
            effect_status = "COMMITTED"
            replayed = True
        else:
            try:
                raw = handler(req["args"])
            except Exception:
                if is_write and eff_key in self._effects:
                    self._effects[eff_key]["stage"] = "FAILED"
                raise
            tf = rule.get("transform") or {}
            allowed = tf.get("allowed_fields")
            mask = tf.get("mask_fields")
            if allowed is None and mask:
                cfg = _compile_allowlist([], mask, "[REDACTED]")
                cfg["mask_only"] = True
                data = _filter_value(raw, cfg, 0, "")
            elif allowed is not None and isinstance(raw, dict):
                data = filter_rows([raw], allowed, mask_fields=mask)[0]
            elif allowed is not None and isinstance(raw, list) and all(isinstance(x, dict) for x in raw):
                data = filter_rows(raw, allowed, mask_fields=mask)
            else:
                data = raw
            if is_write:
                self._effects[eff_key]["stage"] = "COMMITTED"
                self._effects[eff_key]["cached_data"] = data
                effect_status = "COMMITTED"
            else:
                effect_status = "READ_COMMITTED"
            replayed = False

        now = datetime.now(timezone.utc)
        receipt = self._sign_receipt({
            "receipt_version": "1",
            "action_id": req["action_id"],
            "principal": req["principal"]["id"],
            "capability": req["operation"],
            "resource": req["resource"],
            "operation": req["operation"],
            "policy_hash": self.policy_hash,
            "input_hash": sha256_hex(canonical({"sql": None, "args": req["args"]})),
            "effective_request_hash": sha256_hex(canonical({})),
            "output_hash": sha256_hex(canonical(data)),
            "decision": ev["decision"],
            "effect_status": effect_status,
            "timestamp": now.isoformat(),
            "expires_at": (now + timedelta(hours=24)).isoformat(),
            "sequence": self._sequence,
            "prev_receipt_hash": self._last_receipt_hash,
        })
        return {"data": data, "receipt": receipt, "decision": ev["decision"], "replayed": replayed}

    def guard_query(self, req_in: dict, executor: Callable[[str], list[dict]]) -> dict:
        req = {
            "action_id": f"sql-{uuid.uuid4()}",
            "principal": {"type": "agent", "id": req_in["principal"], "tenant": req_in.get("tenant", "default")},
            "purpose": req_in.get("purpose"),
            "resource": req_in.get("resource", "database"),
            "operation": req_in.get("operation", "db.query"),
            "sql": req_in["sql"],
            "classification": req_in.get("classification", "INTERNAL"),
            "idempotency_key": req_in.get("idempotency_key"),
        }
        ev, rule, _eff_key, _replay = self._check_policy_and_effect(req)
        tf = rule.get("transform") or {}
        tenant_field = "" if tf.get("tenant_mode") == "none" else tf.get("tenant_field", "tenant")
        narrowed = narrow_select(
            req["sql"],
            tf.get("allowed_fields", []),
            tf.get("max_rows", 25),
            req["principal"]["tenant"] if tenant_field else None,
            tenant_field=tenant_field,
            allowed_filter_fields=tf.get("allowed_filter_fields"),
            denied_fields=tf.get("denied_fields"),
            allowed_tables=tf.get("allowed_tables"),
        )
        raw_rows = executor(narrowed["effective_sql"])
        rows = filter_rows(raw_rows, tf.get("allowed_fields", []), mask_fields=tf.get("mask_fields"))
        now = datetime.now(timezone.utc)
        receipt = self._sign_receipt({
            "receipt_version": "1",
            "action_id": req["action_id"],
            "principal": req["principal"]["id"],
            "capability": req["operation"],
            "resource": req["resource"],
            "operation": req["operation"],
            "policy_hash": self.policy_hash,
            "input_hash": sha256_hex(canonical({"sql": req["sql"], "args": None})),
            "effective_request_hash": sha256_hex(canonical({"sql": narrowed["effective_sql"]})),
            "output_hash": sha256_hex(canonical(rows)),
            "decision": ev["decision"],
            "effect_status": "READ_COMMITTED",
            "timestamp": now.isoformat(),
            "expires_at": (now + timedelta(hours=24)).isoformat(),
            "sequence": self._sequence,
            "prev_receipt_hash": self._last_receipt_hash,
        })
        return {
            "rows": rows,
            "effective_sql": narrowed["effective_sql"],
            "removed_fields": narrowed["removed_fields"],
            "receipt": receipt,
            "decision": ev["decision"],
        }

    def guard_fetch(self, req_in: dict, fetch_impl: Callable[[str, dict], Any]) -> dict:
        url = req_in["url"]
        check_ssrf(url, req_in.get("allow_private", False))
        parsed = urlparse(url)
        method = req_in["method"].upper()
        req = {
            "action_id": f"http-{uuid.uuid4()}",
            "principal": {"type": "agent", "id": req_in["principal"], "tenant": req_in.get("tenant", "default")},
            "purpose": req_in.get("purpose"),
            "resource": "http-endpoint",
            "operation": f"http.{method.lower()}",
            "args": {"url": url, "headers": req_in.get("headers") or {}, "body": req_in.get("body")},
            "destination": parsed.hostname,
            "classification": "INTERNAL",
            "idempotency_key": req_in.get("idempotency_key"),
        }
        ev, rule, eff_key, replay = self._check_policy_and_effect(req)
        is_write = rule.get("effects", "READ") not in ("READ", "OBSERVE")
        allowed_dests = (rule.get("egress") or {}).get("allowed_destinations")
        if allowed_dests is None and not self._allow_unlisted_http:
            if is_write and eff_key in self._effects and replay is None:
                self._effects[eff_key]["stage"] = "FAILED"
            raise ValueError("egress denied: outbound HTTP requires explicit egress.allowed_destinations")
        if allowed_dests is not None and parsed.hostname not in allowed_dests:
            if is_write and eff_key in self._effects and replay is None:
                self._effects[eff_key]["stage"] = "FAILED"
            raise ValueError(f"egress denied: {parsed.hostname} not in {allowed_dests}")

        if replay is not None:
            response = replay["cached_data"]
            effect_status = "COMMITTED"
            replayed = True
        else:
            try:
                response = fetch_impl(url, {"method": method, "headers": req["args"]["headers"], "body": req["args"]["body"]})
            except Exception:
                if is_write and eff_key in self._effects:
                    self._effects[eff_key]["stage"] = "FAILED"
                raise
            if is_write:
                self._effects[eff_key]["stage"] = "COMMITTED"
                self._effects[eff_key]["cached_data"] = response
                effect_status = "COMMITTED"
            else:
                effect_status = "READ_COMMITTED"
            replayed = False

        now = datetime.now(timezone.utc)
        receipt = self._sign_receipt({
            "receipt_version": "1",
            "action_id": req["action_id"],
            "principal": req["principal"]["id"],
            "capability": req["operation"],
            "resource": req["resource"],
            "operation": req["operation"],
            "policy_hash": self.policy_hash,
            "input_hash": sha256_hex(canonical({"sql": None, "args": req["args"]})),
            "effective_request_hash": sha256_hex(canonical({})),
            "output_hash": sha256_hex(canonical({"status": getattr(response, "status_code", 200)})),
            "decision": ev["decision"],
            "effect_status": effect_status,
            "timestamp": now.isoformat(),
            "expires_at": (now + timedelta(hours=24)).isoformat(),
            "sequence": self._sequence,
            "prev_receipt_hash": self._last_receipt_hash,
        })
        return {"response": response, "receipt": receipt, "decision": ev["decision"], "replayed": replayed}


def selftest() -> None:
    pol = {
        "policy_version": "t",
        "rules": [{"id": "a", "permit": True, "principal": "support-agent", "operation": "customer.search"}],
    }
    assert evaluate(pol, {"principal": {"id": "support-agent"}, "operation": "customer.search"})["decision"] == "ALLOW"
    assert evaluate(pol, {"principal": {"id": "x"}, "operation": "customer.search"})["decision"] == "DENY"
    assert narrow_select("SELECT * FROM customers;", ["id"], 5)["effective_sql"].startswith("SELECT id")
    assert filter_rows([{"id": 1, "ssn": "x"}], ["id"]) == [{"id": 1}]
    assert filter_rows([{"id": 1, "profile": {"name": "a", "ssn": "x"}}], ["id", "profile.name"]) == [
        {"id": 1, "profile": {"name": "a"}}
    ]
    check_ssrf("https://api.example.com/v1")
    print("boundary_sdk selftest PASS")


if __name__ == "__main__":
    selftest()
