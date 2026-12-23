import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import boundary_sdk as b  # noqa: E402


class TestPythonBoundarySdk(unittest.TestCase):
    def test_tool_mask_fixture(self) -> None:
        fixture_path = Path(__file__).resolve().parents[3] / "tests/fixtures/tool-mask.json"
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        for case in fixture["cases"]:
            with self.subTest(transform=case["transform"]):
                boundary = b.Boundary({
                    "policy_version": "fixture", "default_deny": True, "on_error": "deny",
                    "rules": [{"id": "lookup", "permit": True, "operation": "lookup", "transform": case["transform"]}],
                })
                result = boundary.guard_tool({"tool": "lookup", "principal": "tester"}, lambda _: fixture["input"])
                self.assertEqual(result["data"], case["expected"])

    def test_sql_ast_narrowing_fixes_where_bug_and_preserves_clauses(self) -> None:
        r = b.narrow_select(
            "SELECT DISTINCT c.id, c.name, c.ssn FROM public.customers AS c WHERE c.status = 'active' ORDER BY c.id DESC LIMIT 50 OFFSET 10;",
            ["id", "name"],
            15,
            tenant_value="acme's",
            tenant_field="org_id",
        )
        self.assertEqual(
            r["effective_sql"],
            "SELECT DISTINCT c.id, c.name FROM public.customers AS c WHERE (c.status = 'active') AND c.org_id = 'acme''s' ORDER BY c.id DESC LIMIT 15 OFFSET 10",
        )
        self.assertEqual(r["removed_fields"], ["ssn"])

    def test_sql_ast_blocks_sqli_tautologies_case_bypasses_and_table_escapes(self) -> None:
        bad_queries = [
            "SELECT id FROM customers WHERE id = 1; DROP TABLE customers",
            "SELECT id FROM customers WHERE id = 1 OR 1 < 2",
            "SELECT id FROM customers WHERE id = 1 OR id = id",
            "SELECT id FROM customers AS c WHERE id = 1 OR c.id = id",
            "SELECT id FROM customers WHERE id = 1 OR NOT (id < id)",
            "SELECT id FROM customers WHERE id = 1 OR NOT (id != id)",
            "SELECT id FROM customers WHERE id = 1 OR id BETWEEN id AND id",
            "SELECT id FROM customers WHERE id = 1 OR id IS NULL OR id IS NOT NULL",
            "SELECT id FROM customers WHERE id = 1 OR NOT (id BETWEEN 2 AND 1)",
            "SELECT id FROM customers WHERE id = 1 OR status LIKE '%'",
            "SELECT id FROM customers WHERE 1 = 1",
            "SELECT id FROM customers UNION SELECT ssn FROM secrets",
            "SELECT id FROM customers JOIN secrets ON true",
            "WITH t AS (SELECT * FROM secrets) SELECT id FROM customers",
            "SELECT pg_sleep(5) FROM customers",
            "SELECT xmin, id FROM customers",
            "SELECT id FROM pg_catalog.pg_shadow",
        ]
        for sql in bad_queries:
            with self.subTest(sql=sql):
                with self.assertRaises(ValueError):
                    b.narrow_select(sql, ["id", "name"], 10, tenant_value="acme")

        # Case-insensitive denied_fields
        with self.assertRaises(ValueError):
            b.narrow_select(
                "SELECT id FROM customers WHERE SSN LIKE '9%'",
                ["id", "name"],
                10,
                denied_fields=["ssn"],
            )

        # allowed_tables enforcement
        ok_tbl = b.narrow_select("SELECT ID FROM public.CUSTOMERS", ["id"], 10, allowed_tables=["customers"])
        self.assertEqual(ok_tbl["effective_sql"], "SELECT ID FROM public.CUSTOMERS LIMIT 10")
        with self.assertRaises(ValueError):
            b.narrow_select("SELECT id FROM admin_secrets", ["id"], 10, allowed_tables=["customers"])
        with self.assertRaises(ValueError):
            b.narrow_select("SELECT id FROM secret_schema.customers", ["id"], 10, allowed_tables=["customers"])

    def test_dot_path_filter_rows_masking_and_proto_guard(self) -> None:
        rows = [
            {
                "id": "u1",
                "profile": {"name": "Alice", "phone": "555-0100", "ssn": "999"},
                "internal_audit": {"name": "Secret"},
                "__proto__": {"admin": True},
            }
        ]
        filtered = b.filter_rows(
            rows,
            ["id", "profile.name", "profile.phone", "__proto__"],
            mask_fields=["profile.phone"],
        )
        self.assertEqual(
            filtered,
            [{"id": "u1", "profile": {"name": "Alice", "phone": "[REDACTED]"}}],
        )

    def test_ssrf_cidr_ipv4_ipv6_trailing_dots_and_metadata(self) -> None:
        blocked = [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://100.100.100.200/latest",
            "http://0x7f.0.0.1:8080/admin",
            "http://2130706433/admin",
            "http://[::ffff:127.0.0.1]/admin",
            "http://[fe80::1]/",
            "http://[fd00::1]/",
            "http://localhost./admin",
            "http://metadata.google.internal./",
            "http://user:pass@example.com/",
        ]
        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    b.check_ssrf(url)

        b.check_ssrf("https://api.crm.example.com/tickets")

    def test_guard_fetch_retry_verify_receipt_offline_and_attenuation(self) -> None:
        policy = {
            "policy_version": "py-v1",
            "default_deny": True,
            "on_error": "deny",
            "rules": [
                {
                    "id": "http-post",
                    "permit": True,
                    "principal": "support-agent",
                    "operation": "http.post",
                    "egress": {"allowed_destinations": ["api.crm.example.com"]},
                    "effects": "SEND",
                },
            ],
        }
        boundary = b.Boundary(policy)

        post_calls = 0

        def fake_fetch(_u: str, _i: dict) -> dict:
            nonlocal post_calls
            post_calls += 1
            return {"status_code": 201, "ok": True}

        r1 = boundary.guard_fetch(
            {
                "method": "POST",
                "url": "https://api.crm.example.com/tickets",
                "body": {"title": "Help"},
                "principal": "support-agent",
                "idempotency_key": "py-http-1",
            },
            fake_fetch,
        )
        r2 = boundary.guard_fetch(
            {
                "method": "POST",
                "url": "https://api.crm.example.com/tickets",
                "body": {"title": "Help"},
                "principal": "support-agent",
                "idempotency_key": "py-http-1",
            },
            fake_fetch,
        )
        self.assertEqual(post_calls, 1)
        self.assertFalse(r1["replayed"])
        self.assertTrue(r2["replayed"])
        self.assertEqual(r2["response"], {"status_code": 201, "ok": True})

        # verify_receipt_offline and verify_receipt must NEVER return True on forged signatures or crash on bad expiry
        forged = {**r1["receipt"], "signature": "FORGED_GARBAGE"}
        self.assertFalse(b.verify_receipt_offline(forged))
        self.assertFalse(b.verify_receipt_offline(forged, secret=boundary._secret))
        self.assertTrue(b.verify_receipt_offline(r1["receipt"], secret=boundary._secret))
        self.assertFalse(boundary.verify_receipt({**r1["receipt"], "expires_at": "not-a-date"}))

        # is_attenuated enforces resource, operation, purpose, temporal, scope, rate
        parent = {
            "id": "p",
            "resource": {"type": "customer", "scope": {"tenant": "acme"}},
            "operation": {"type": "search"},
            "purpose": {"id": "support"},
            "constraints": {"allowed_fields": ["id"], "max_rows": 10},
            "temporal": {"not_after": "2026-12-31T00:00:00Z"},
            "rate": {"max_per_minute": 10},
        }
        self.assertFalse(b.is_attenuated({**parent, "resource": {"type": "admin", "scope": {"tenant": "acme"}}}, parent))
        self.assertFalse(b.is_attenuated({**parent, "operation": {"type": "delete"}}, parent))
        self.assertFalse(b.is_attenuated({**parent, "purpose": {"id": "marketing"}}, parent))
        self.assertFalse(b.is_attenuated({**parent, "temporal": {}}, parent))
        self.assertFalse(b.is_attenuated({**parent, "rate": {"max_per_minute": 50}}, parent))

    def test_boundary_runtime_guards_tool_query_fetch_and_idempotency(self) -> None:
        policy = {
            "policy_version": "py-v1",
            "default_deny": True,
            "on_error": "deny",
            "rules": [
                {
                    "id": "search",
                    "permit": True,
                    "principal": "support-agent",
                    "operation": "customer.search",
                    "transform": {"max_rows": 5, "allowed_fields": ["id", "profile.name"]},
                    "effects": "READ",
                },
                {
                    "id": "sql",
                    "permit": True,
                    "principal": "support-agent",
                    "operation": "db.query",
                    "transform": {"max_rows": 5, "allowed_fields": ["id", "name"], "tenant_field": "org_id"},
                    "effects": "READ",
                },
                {
                    "id": "charge",
                    "permit": True,
                    "principal": "support-agent",
                    "operation": "billing.charge",
                    "transform": {"max_rows": 1, "allowed_fields": ["charge_id", "amount"]},
                    "effects": "PAY",
                },
                {
                    "id": "http",
                    "permit": True,
                    "principal": "support-agent",
                    "operation": "http.post",
                    "egress": {"allowed_destinations": ["api.crm.example.com"]},
                    "effects": "SEND",
                },
            ],
        }
        boundary = b.Boundary(policy)

        tool_res = boundary.guard_tool(
            {"tool": "customer.search", "principal": "support-agent", "tenant": "acme"},
            lambda _args: {"id": "1", "profile": {"name": "Ada", "ssn": "000"}},
        )
        self.assertEqual(tool_res["data"], {"id": "1", "profile": {"name": "Ada"}})
        self.assertTrue(boundary.verify_receipt(tool_res["receipt"]))

        calls = 0

        def charge(_args: dict) -> dict:
            nonlocal calls
            calls += 1
            return {"charge_id": "ch_1", "amount": 50, "secret": "drop"}

        c1 = boundary.guard_tool(
            {
                "tool": "billing.charge",
                "principal": "support-agent",
                "tenant": "acme",
                "idempotency_key": "py-pay-1",
                "args": {"amount": 50},
            },
            charge,
        )
        c2 = boundary.guard_tool(
            {
                "tool": "billing.charge",
                "principal": "support-agent",
                "tenant": "acme",
                "idempotency_key": "py-pay-1",
                "args": {"amount": 50},
            },
            charge,
        )
        self.assertEqual(calls, 1)
        self.assertFalse(c1["replayed"])
        self.assertTrue(c2["replayed"])
        self.assertEqual(c2["data"], {"charge_id": "ch_1", "amount": 50})

        with self.assertRaises(ValueError):
            boundary.guard_tool(
                {
                    "tool": "billing.charge",
                    "principal": "support-agent",
                    "tenant": "acme",
                    "idempotency_key": "py-pay-1",
                    "args": {"amount": 5000},
                },
                charge,
            )

        q_res = boundary.guard_query(
            {
                "principal": "support-agent",
                "tenant": "acme",
                "sql": "SELECT * FROM customers WHERE id = 1 ORDER BY id DESC LIMIT 100",
            },
            lambda eff: [{"id": 1, "name": "Ada", "ssn": "x"}],
        )
        self.assertEqual(
            q_res["effective_sql"],
            "SELECT id, name FROM customers WHERE (id = 1) AND org_id = 'acme' ORDER BY id DESC LIMIT 5",
        )
        self.assertEqual(q_res["rows"], [{"id": 1, "name": "Ada"}])

        with self.assertRaises(ValueError):
            boundary.guard_fetch(
                {"method": "POST", "url": "https://evil.example/steal", "principal": "support-agent"},
                lambda _u, _i: {"status": 200},
            )

    def test_is_attenuated_closes_partial_drop_bypasses(self) -> None:
        parent = {
            "id": "p",
            "resource": {"type": "customer", "scope": {"tenant": "acme", "region": "us"}},
            "operation": {"type": "search"},
            "purpose": {"id": "support"},
            "constraints": {
                "allowed_fields": ["id", "name"],
                "denied_fields": ["ssn", "secret"],
                "mask_fields": ["phone"],
                "allowed_filter_fields": ["id", "status"],
                "max_rows": 20,
            },
            "temporal": {
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": "2026-12-31T00:00:00Z",
            },
            "rate": {"max_per_minute": 10},
        }

        # Valid narrowed child succeeds (extra scope key, tighter temporal window, case-insensitive constraints)
        valid_child = {
            **parent,
            "id": "c-ok",
            "resource": {"type": "customer", "scope": {"tenant": "acme", "region": "us", "env": "prod"}},
            "constraints": {
                "allowed_fields": ["id"],
                "denied_fields": ["SSN", "Secret", "token"],
                "mask_fields": ["Phone", "email"],
                "allowed_filter_fields": ["ID"],
                "max_rows": 10,
            },
            "temporal": {
                "not_before": "2026-02-01T00:00:00Z",
                "not_after": "2026-06-30T00:00:00Z",
            },
        }
        self.assertTrue(b.is_attenuated(valid_child, parent))

        # Temporal partial drops, unparseable timestamps, and inverted window
        self.assertFalse(
            b.is_attenuated({**valid_child, "temporal": {"not_before": "2026-02-01T00:00:00Z"}}, parent)
        )
        self.assertFalse(
            b.is_attenuated({**valid_child, "temporal": {"not_after": "2026-06-30T00:00:00Z"}}, parent)
        )
        self.assertFalse(
            b.is_attenuated(
                {**valid_child, "temporal": {"not_before": "not-a-ts", "not_after": "2026-06-30T00:00:00Z"}},
                parent,
            )
        )
        self.assertFalse(
            b.is_attenuated(
                {**valid_child, "temporal": {"not_before": "2026-02-01T00:00:00Z", "not_after": "bad-ts"}},
                parent,
            )
        )
        self.assertFalse(
            b.is_attenuated(
                {**valid_child, "temporal": {"not_before": "2026-08-01T00:00:00Z", "not_after": "2026-06-30T00:00:00Z"}},
                parent,
            )
        )
        unbounded_parent = {k: v for k, v in parent.items() if k != "temporal"}
        self.assertFalse(
            b.is_attenuated({**valid_child, "temporal": {"not_after": "bad-ts"}}, unbounded_parent)
        )

        # Purpose drop
        self.assertFalse(b.is_attenuated({**valid_child, "purpose": {}}, parent))
        self.assertFalse(b.is_attenuated({k: v for k, v in valid_child.items() if k != "purpose"}, parent))

        # Resource scope partial drop / mutation
        self.assertFalse(
            b.is_attenuated({**valid_child, "resource": {"type": "customer", "scope": {"tenant": "acme"}}}, parent)
        )
        self.assertFalse(
            b.is_attenuated({**valid_child, "resource": {"type": "customer", "scope": {}}}, parent)
        )
        self.assertFalse(
            b.is_attenuated(
                {**valid_child, "resource": {"type": "customer", "scope": {"tenant": "evil", "region": "us"}}},
                parent,
            )
        )

        # Constraints monotonicity: denied_fields, mask_fields, allowed_filter_fields
        self.assertFalse(
            b.is_attenuated(
                {**valid_child, "constraints": {**valid_child["constraints"], "denied_fields": ["ssn"]}},
                parent,
            )
        )
        self.assertFalse(
            b.is_attenuated(
                {**valid_child, "constraints": {**valid_child["constraints"], "mask_fields": []}},
                parent,
            )
        )
        self.assertFalse(
            b.is_attenuated(
                {
                    **valid_child,
                    "constraints": {k: v for k, v in valid_child["constraints"].items() if k != "allowed_filter_fields"},
                },
                parent,
            )
        )
        self.assertFalse(
            b.is_attenuated(
                {**valid_child, "constraints": {**valid_child["constraints"], "allowed_filter_fields": ["id", "ssn"]}},
                parent,
            )
        )
        # Child may narrow allowed_filter_fields to empty list []
        self.assertTrue(
            b.is_attenuated(
                {**valid_child, "constraints": {**valid_child["constraints"], "allowed_filter_fields": []}},
                parent,
            )
        )

    def test_sql_ast_complementary_or_tautologies_and_non_tautologies(self) -> None:
        tautologies = [
            "SELECT id FROM customers WHERE id = 1 OR id != 1",
            "SELECT id FROM customers WHERE id = 1 OR id <> 1",
            "SELECT id FROM customers WHERE 1 = id OR id != 1",
            "SELECT id FROM customers WHERE id = 1 OR 1 != id",
            "SELECT id FROM customers WHERE id < 5 OR id >= 5",
            "SELECT id FROM customers WHERE id > 5 OR id <= 5",
            "SELECT id FROM customers WHERE 5 > id OR id >= 5",
            "SELECT id FROM customers WHERE id < 5 OR 5 <= id",
            "SELECT id FROM customers WHERE name LIKE 'a%' OR name NOT LIKE 'a%'",
            "SELECT id FROM customers WHERE name ILIKE 'a%' OR name NOT ILIKE 'a%'",
            "SELECT id FROM customers AS c WHERE c.id = 1 OR id != 1",
            "SELECT id FROM customers WHERE id = 1 OR (status = 'active' OR id != 1)",
            "SELECT id FROM customers WHERE status = 'active' AND (id = 1 OR id != 1)",
            "SELECT id FROM customers WHERE id = 1 OR NOT (id = 1)",
            "SELECT id FROM customers WHERE status ILIKE '%%'",
            "SELECT id FROM customers WHERE id <= 5 OR id >= 5",
            "SELECT id FROM customers WHERE id > 1 OR id < 2",
            "SELECT id FROM customers WHERE id IN (1, 2) OR id NOT IN (1, 2)",
            "SELECT id FROM customers WHERE id BETWEEN 1 AND 5 OR id NOT BETWEEN 1 AND 5",
            "SELECT other.* FROM customers AS c",
            'SELECT id FROM customers WHERE "xmin" = 1',
        ]
        for sql in tautologies:
            with self.subTest(sql=sql):
                with self.assertRaises(ValueError):
                    b.narrow_select(sql, ["id", "name"], 10, tenant_value="acme")

        quoted = b.narrow_select('SELECT "user" FROM "order" WHERE "user" = $1', ["user"], 10)
        self.assertEqual(quoted["effective_sql"], 'SELECT "user" FROM "order" WHERE "user" = $1 LIMIT 10')

        allowed_queries = [
            "SELECT id FROM customers WHERE id = 1 OR id = 2",
            "SELECT id FROM customers WHERE id < 5 OR id > 5",
            "SELECT id FROM customers WHERE id < 5 OR 5 >= id",
            "SELECT id FROM customers WHERE id = ? OR id != ?",
        ]
        for sql in allowed_queries:
            with self.subTest(sql=sql):
                res = b.narrow_select(sql, ["id", "name"], 10, tenant_value="acme")
                self.assertIn("tenant = 'acme'", res["effective_sql"])

    def test_parity_closure_policy_filter_ssrf_attenuation_and_write_query(self) -> None:
        # 1. filter_rows preserves None and bounds nested array depth
        self.assertEqual(
            b.filter_rows([{"id": 1, "note": None}], ["id", "note"]),
            [{"id": 1, "note": None}],
        )
        deep: list = [{"a": 1}]
        for _ in range(100):
            deep = [deep]
        self.assertIsInstance(b.filter_rows([{"nested": deep}], ["nested", "a"]), list)

        # 2. evaluate honors resource, when.tenant, when.args, globs, sci-notation, missing classification
        pol = {
            "policy_version": "py-par-1",
            "rules": [
                {
                    "id": "allow",
                    "permit": True,
                    "principal": "bot*",
                    "resource": "db",
                    "operation": "billing.*",
                    "when": {"tenant": "acme", "classification_lte": "INTERNAL", "args": {"amount": {"lte": 100}}},
                },
                {
                    "id": "forbid-big",
                    "permit": False,
                    "principal": "*",
                    "operation": "billing.*",
                    "when": {"args": {"amount": {"gt": 50}}},
                },
            ],
        }
        self.assertEqual(
            b.evaluate(pol, {"principal": {"id": "bot-1", "tenant": "acme"}, "resource": "db", "operation": "billing.refund", "classification": "INTERNAL", "args": {"amount": 25}})["decision"],
            "ALLOW",
        )
        self.assertEqual(
            b.evaluate(pol, {"principal": {"id": "bot-1", "tenant": "evil"}, "resource": "db", "operation": "billing.refund", "classification": "INTERNAL", "args": {"amount": 25}})["decision"],
            "DENY",
        )
        self.assertEqual(
            b.evaluate(pol, {"principal": {"id": "bot-1", "tenant": "acme"}, "resource": "other", "operation": "billing.refund", "classification": "INTERNAL", "args": {"amount": 25}})["decision"],
            "DENY",
        )
        self.assertEqual(
            b.evaluate(pol, {"principal": {"id": "bot-1", "tenant": "acme"}, "resource": "db", "operation": "billing.refund", "classification": "INTERNAL", "args": {"amount": "1e4"}})["decision"],
            "DENY",
        )
        self.assertEqual(
            b.evaluate(pol, {"principal": {"id": "bot-1", "tenant": "acme"}, "resource": "db", "operation": "billing.refund", "args": {"amount": 25}})["decision"],
            "DENY",
        )

        # 3. is_attenuated closes empty list bypass, bogus classification, egress drop, wildcard narrowing
        self.assertFalse(b.is_attenuated({"constraints": {"allowed_fields": ["id"]}}, {"constraints": {"allowed_fields": []}}))
        self.assertFalse(b.is_attenuated({"constraints": {"allowed_tables": ["t"]}}, {"constraints": {"allowed_tables": []}}))
        self.assertFalse(
            b.is_attenuated(
                {"data_policy": {"maximum_classification": "BOGUS"}},
                {"data_policy": {"maximum_classification": "BOGUS"}},
            )
        )
        self.assertFalse(b.is_attenuated({}, {"egress": {"allowed_destinations": ["api.example.com"]}}))
        self.assertTrue(
            b.is_attenuated(
                {"constraints": {"allowed_fields": ["profile.name"]}},
                {"constraints": {"allowed_fields": ["profile.*"]}},
            )
        )

        # 4. check_ssrf blocks metadata in IPv4-compat and SIIT even with allow_private=True
        for url in ("http://[::169.254.169.254]/", "http://[::ffff:0:169.254.169.254]/"):
            with self.assertRaises(ValueError):
                b.check_ssrf(url, allow_private=True)
        with self.assertRaises(ValueError):
            b.check_ssrf("http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/", allow_private=False)

        # 5. canonical rejects NaN/Infinity
        with self.assertRaises(ValueError):
            b.canonical({"x": float("nan")})

        # 6. guard_tool filters mixed arrays, guard_query commits/replays writes, verify_receipt_chain
        bd = b.Boundary({
            "policy_version": "py-w",
            "rules": [
                {"id": "mix", "permit": True, "principal": "a", "operation": "lookup", "transform": {"allowed_fields": ["id"]}},
                {"id": "wq", "permit": True, "principal": "a", "operation": "db.query", "effects": "WRITE", "transform": {"allowed_fields": ["id"]}},
                {"id": "http", "permit": True, "principal": "a", "operation": "http.get", "egress": {"allowed_destinations": ["api.crm.example.com"]}},
            ],
        })
        mix = bd.guard_tool({"tool": "lookup", "principal": "a"}, lambda _: [{"id": 1, "ssn": "999"}, "note"])
        self.assertEqual(mix["data"], [{"id": 1}, "note"])

        calls = 0

        def run_q(_sql: str) -> list[dict]:
            nonlocal calls
            calls += 1
            return [{"id": 1, "ssn": "secret"}]

        q1 = bd.guard_query({"principal": "a", "idempotency_key": "wq-1", "sql": "SELECT id FROM t"}, run_q)
        q2 = bd.guard_query({"principal": "a", "idempotency_key": "wq-1", "sql": "SELECT id FROM t"}, run_q)
        self.assertEqual(calls, 1)
        self.assertTrue(q2["replayed"])
        self.assertTrue(bd.verify_receipt_chain([mix["receipt"], q1["receipt"], q2["receipt"]])["valid"])

        with self.assertRaises(ValueError):
            bd.guard_fetch(
                {"method": "GET", "url": "https://api.crm.example.com/", "principal": "a", "headers": {"Authorization": "Bearer secret"}},
                lambda _u, _i: {"status_code": 200},
            )

    def test_shared_core_parity_fixture(self) -> None:
        fx_path = Path(__file__).resolve().parents[3] / "tests/fixtures/core-parity.json"
        fx = json.loads(fx_path.read_text(encoding="utf-8"))
        for c in fx["policy_cases"]:
            with self.subTest(policy_case=c["name"]):
                self.assertEqual(b.evaluate(fx["policy"], c["req"])["decision"], c["expect"])
        for sql in fx["sql_reject"]:
            with self.subTest(sql_reject=sql):
                with self.assertRaises(ValueError):
                    b.narrow_select(sql, ["id"], 5)
        for rw in fx["sql_rewrite"]:
            with self.subTest(sql_rewrite=rw["sql"]):
                res = b.narrow_select(rw["sql"], rw["allowed_fields"], rw["max_rows"])
                self.assertEqual(res["effective_sql"], rw["expected"])
        for fc in fx["filter_cases"]:
            self.assertEqual(b.filter_rows(fc["rows"], fc["allowed_fields"]), fc["expected"])
        for url in fx["ssrf_reject"]:
            with self.subTest(ssrf_reject=url):
                with self.assertRaises(ValueError):
                    b.check_ssrf(url)

        # Boundary.__init__ rejects malformed policy fail-closed, narrow_select rejects max_rows < 1
        with self.assertRaises(ValueError):
            b.Boundary({"policy_version": "", "rules": []})
        with self.assertRaises(ValueError):
            b.narrow_select("SELECT id FROM t", ["id"], 0)


if __name__ == "__main__":
    unittest.main()
