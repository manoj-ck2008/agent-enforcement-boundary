import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { narrowSelect, parseSelect, hasOrTautology } from '../core/transform.js';
import { BoundaryError } from '../core/errors.js';
import { createBoundary, type PolicyFile } from '../index.js';

describe('SQL AST parser and semantic narrower (Slice 1)', () => {
  it('rejects stacked SQL queries hidden inside WHERE clauses', () => {
    const opts = { allowed_fields: ['id', 'name'], max_rows: 10, tenant_field: 'tenant', tenant_value: 'acme' };
    for (const sql of [
      'SELECT id FROM customers WHERE id = 1; DROP TABLE customers',
      'SELECT id FROM customers WHERE id = 1; SELECT ssn FROM secrets;',
      'SELECT * FROM customers; DELETE FROM customers',
    ]) {
      assert.throws(
        () => narrowSelect(sql, opts),
        (err: unknown) => err instanceof BoundaryError && err.code === 'TransformationError',
        `Expected stacked SQL to be rejected: ${sql}`,
      );
    }
  });

  it('rejects AST tautologies and constant-true expressions beyond literal equality', () => {
    const opts = { allowed_fields: ['id'], max_rows: 10, tenant_field: 'tenant', tenant_value: 'acme' };
    for (const sql of [
      'SELECT id FROM customers WHERE id = 1 OR 1 < 2',
      "SELECT id FROM customers WHERE id = 1 OR 'a' != 'b'",
      'SELECT id FROM customers WHERE id = 1 OR NOT FALSE',
      'SELECT id FROM customers WHERE id = 1 OR TRUE',
      'SELECT id FROM customers WHERE id = 1 OR 2 BETWEEN 1 AND 3',
      "SELECT id FROM customers WHERE id = 1 OR 'x' IN ('x', 'y')",
      'SELECT id FROM customers WHERE id = 1 OR NULL IS NULL',
      'SELECT id FROM customers WHERE id = 1 OR id = id',
      'SELECT id FROM customers c WHERE c.id = 99 OR c.id = c.id',
      'SELECT id FROM customers WHERE 1 = 1',
      'SELECT id FROM customers WHERE 1 = 0',
    ]) {
      assert.throws(
        () => narrowSelect(sql, opts),
        (err: unknown) => err instanceof BoundaryError && err.code === 'TransformationError',
        `Expected tautology/constant predicate to be rejected: ${sql}`,
      );
    }
    assert.equal(hasOrTautology('id = 1 OR 1 < 2'), true);
    assert.equal(hasOrTautology('id = 1 OR id = id'), true);
    assert.equal(hasOrTautology("status = 'a' OR status = 'b'"), false);
  });

  it('rejects SQL functions, CTEs, system catalogs, system columns, comma joins, and locking clauses', () => {
    const opts = { allowed_fields: ['id', 'name'], max_rows: 10 };
    for (const sql of [
      'WITH t AS (SELECT * FROM secrets) SELECT id FROM customers',
      'SELECT pg_sleep(5) FROM customers',
      'SELECT id FROM customers WHERE length(ssn) > 5',
      'SELECT id FROM customers, secrets WHERE customers.id = 1',
      'SELECT id FROM customers FOR UPDATE',
      'SELECT xmin, id FROM customers',
      'SELECT id FROM customers WHERE ctid IS NOT NULL',
      'SELECT id FROM pg_catalog.pg_shadow',
      'SELECT id FROM information_schema.columns',
      'SELECT id FROM sqlite_master',
      'SELECT id FROM customers GROUP BY id HAVING count(*) > 1',
      'SELECT id FROM customers WHERE name = $$evil$$',
      "SELECT id FROM customers WHERE name = 'a\\' OR 1=1'",
    ]) {
      assert.throws(
        () => narrowSelect(sql, opts),
        (err: unknown) => err instanceof BoundaryError && err.code === 'TransformationError',
        `Expected unsafe SQL construct to be rejected: ${sql}`,
      );
    }
  });

  it('parses and canonically reconstructs DISTINCT, aliases, ORDER BY, OFFSET, parameters, and escaped quotes', () => {
    const r = narrowSelect(
      "SELECT DISTINCT c.id, c.name, c.ssn FROM public.customers AS c WHERE (c.status IN ('active', 'trial') OR c.tier = $1) AND c.note != 'semi;colon -- safe''quote' AND c.deleted_at IS NULL AND c.score BETWEEN 10 AND 100 ORDER BY c.id DESC, c.name ASC LIMIT 50 OFFSET 20;",
      {
        allowed_fields: ['id', 'name', 'status'],
        max_rows: 15,
        tenant_field: 'org_id',
        tenant_value: "acme's",
      },
    );

    assert.equal(
      r.effective_sql,
      "SELECT DISTINCT c.id, c.name FROM public.customers AS c WHERE ((c.status IN ('active', 'trial') OR c.tier = $1) AND c.note != 'semi;colon -- safe''quote' AND c.deleted_at IS NULL AND c.score BETWEEN 10 AND 100) AND c.org_id = 'acme''s' ORDER BY c.id DESC, c.name ASC LIMIT 15 OFFSET 20",
    );
    assert.deepEqual(r.removed_fields, ['ssn']);
  });

  it('blocks blind WHERE and ORDER BY side-channel inference when allowed_filter_fields or denied_fields are set', () => {
    assert.throws(
      () =>
        narrowSelect("SELECT id FROM customers WHERE ssn LIKE '123%'", {
          allowed_fields: ['id', 'name'],
          allowed_filter_fields: ['id', 'status'],
          max_rows: 10,
        }),
      (err: unknown) => err instanceof BoundaryError && err.code === 'TransformationError',
    );

    assert.throws(
      () =>
        narrowSelect('SELECT id FROM customers ORDER BY salary DESC', {
          allowed_fields: ['id', 'name'],
          allowed_filter_fields: ['id', 'created_at'],
          max_rows: 10,
        }),
      (err: unknown) => err instanceof BoundaryError && err.code === 'TransformationError',
    );

    const ok = narrowSelect("SELECT id FROM customers WHERE status = 'active' ORDER BY created_at DESC", {
      allowed_fields: ['id'],
      allowed_filter_fields: ['status', 'created_at'],
      max_rows: 10,
      tenant_field: 'tenant_id',
      tenant_value: 't1',
    });
    assert.equal(
      ok.effective_sql,
      "SELECT id FROM customers WHERE (status = 'active') AND tenant_id = 't1' ORDER BY created_at DESC LIMIT 10",
    );
  });

  it('threads rule.transform.tenant_field and allowed_filter_fields through createBoundary.guardQuery', async () => {
    const policy: PolicyFile = {
      policy_version: 'sql-policy-v1',
      default_deny: true,
      on_error: 'deny',
      rules: [
        {
          id: 'sql-rule',
          permit: true,
          principal: 'analyst',
          operation: 'db.query',
          transform: {
            max_rows: 20,
            allowed_fields: ['id', 'name'],
            allowed_filter_fields: ['status', 'created_at'],
            tenant_field: 'org_id',
          },
          effects: 'READ',
        },
      ],
    };
    const boundary = createBoundary({ policy });

    let seenSql = '';
    const res = await boundary.guardQuery(
      {
        principal: 'analyst',
        tenant: 'acme',
        sql: "SELECT * FROM accounts WHERE status = 'open' ORDER BY created_at DESC LIMIT 100",
      },
      async (effectiveSql) => {
        seenSql = effectiveSql;
        return [{ id: 1, name: 'Acme Corp', ssn: 'secret' }];
      },
    );

    assert.equal(
      seenSql,
      "SELECT id, name FROM accounts WHERE (status = 'open') AND org_id = 'acme' ORDER BY created_at DESC LIMIT 20",
    );
    assert.deepEqual(res.rows, [{ id: 1, name: 'Acme Corp' }]);

    await assert.rejects(
      () =>
        boundary.guardQuery(
          {
            principal: 'analyst',
            tenant: 'acme',
            sql: "SELECT id FROM accounts WHERE ssn LIKE '9%'",
          },
          async () => [],
        ),
      (err: unknown) => err instanceof BoundaryError && err.code === 'TransformationError',
    );
  });

  it('parseSelect returns structured AST metadata including offset and orderBy', () => {
    const parsed = parseSelect('SELECT id, name FROM users WHERE active = TRUE ORDER BY id DESC LIMIT 5 OFFSET 10');
    assert.deepEqual(parsed.fields, ['id', 'name']);
    assert.equal(parsed.table, 'users');
    assert.equal(parsed.limit, 5);
    assert.equal(parsed.offset, 10);
    assert.deepEqual(parsed.orderBy, ['id DESC']);
  });
});
