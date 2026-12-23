import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { narrowSelect, isAttenuated, BoundaryError, createBoundary, type PolicyFile } from '../index.js';

describe('Slice A: SQL AST tautology, case-sensitivity & allowed_tables closure', () => {
  it('rejects qualifier-mismatch tautology (c.id = id)', () => {
    assert.throws(
      () =>
        narrowSelect('SELECT id FROM customers AS c WHERE id = 1 OR c.id = id', {
          allowed_fields: ['id'],
          max_rows: 10,
          tenant_field: 'tenant',
          tenant_value: 'acme',
        }),
      (e: unknown) => e instanceof BoundaryError && e.code === 'TransformationError',
    );
  });

  it('rejects negated irreflexive comparisons (NOT (id < id), NOT (id != id), etc.)', () => {
    for (const sql of [
      'SELECT id FROM customers WHERE id = 1 OR NOT (id < id)',
      'SELECT id FROM customers WHERE id = 1 OR NOT (id > id)',
      'SELECT id FROM customers WHERE id = 1 OR NOT (id != id)',
      'SELECT id FROM customers WHERE id = 1 OR NOT (id <> id)',
    ]) {
      assert.throws(
        () => narrowSelect(sql, { allowed_fields: ['id'], max_rows: 10 }),
        (e: unknown) => e instanceof BoundaryError && e.code === 'TransformationError',
        `Expected negated irreflexive tautology rejection: ${sql}`,
      );
    }
  });

  it('rejects reflexive BETWEEN tautologies (id BETWEEN id AND id)', () => {
    assert.throws(
      () =>
        narrowSelect('SELECT id FROM customers WHERE id = 1 OR id BETWEEN id AND id', {
          allowed_fields: ['id'],
          max_rows: 10,
        }),
      (e: unknown) => e instanceof BoundaryError && e.code === 'TransformationError',
    );
  });

  it('enforces case-insensitive SQL identifier matching for denied_fields and allowed_fields', () => {
    assert.throws(
      () =>
        narrowSelect("SELECT id FROM customers WHERE SSN LIKE '9%'", {
          allowed_fields: ['id', 'name'],
          denied_fields: ['ssn'],
          max_rows: 10,
        }),
      (e: unknown) => e instanceof BoundaryError && e.code === 'TransformationError',
    );

    const ok = narrowSelect('SELECT ID, Name FROM customers WHERE STATUS = $1', {
      allowed_fields: ['id', 'name'],
      allowed_filter_fields: ['status'],
      max_rows: 10,
      tenant_field: 'org_id',
      tenant_value: 'acme',
    });
    assert.equal(ok.effective_sql, "SELECT ID, Name FROM customers WHERE (STATUS = $1) AND org_id = 'acme' LIMIT 10");
  });

  it('enforces allowed_tables case-insensitively and blocks widening in delegation', async () => {
    const ok1 = narrowSelect('SELECT id FROM customers', {
      allowed_fields: ['id'],
      allowed_tables: ['customers'],
      max_rows: 10,
    });
    assert.equal(ok1.effective_sql, 'SELECT id FROM customers LIMIT 10');

    const ok2 = narrowSelect('SELECT id FROM public.CUSTOMERS', {
      allowed_fields: ['id'],
      allowed_tables: ['customers'],
      max_rows: 10,
    });
    assert.equal(ok2.effective_sql, 'SELECT id FROM public.CUSTOMERS LIMIT 10');

    for (const evilSql of ['SELECT id FROM admin_secrets', 'SELECT id FROM ADMIN_SECRETS']) {
      assert.throws(
        () =>
          narrowSelect(evilSql, {
            allowed_fields: ['id'],
            allowed_tables: ['customers'],
            max_rows: 10,
          }),
        (e: unknown) => e instanceof BoundaryError && e.code === 'TransformationError',
      );
    }

    const policy: PolicyFile = {
      policy_version: 'tbl-v1',
      default_deny: true,
      on_error: 'deny',
      rules: [
        {
          id: 'customers-only',
          permit: true,
          principal: 'analyst',
          operation: 'db.query',
          transform: {
            max_rows: 10,
            allowed_fields: ['id', 'name'],
            allowed_tables: ['customers'],
          },
          effects: 'READ',
        },
      ],
    };

    const boundary = createBoundary({ policy });
    await assert.rejects(
      () =>
        boundary.guardQuery(
          { principal: 'analyst', tenant: 'acme', sql: 'SELECT id, name FROM admin_secrets' },
          async () => [],
        ),
      (e: unknown) => e instanceof BoundaryError && e.code === 'TransformationError',
    );

    const parentCap = {
      capability_version: '1' as const,
      id: 'p',
      principal: { type: 'agent', id: 'a' },
      resource: { type: 'database' },
      operation: { type: 'db.query' },
      constraints: { allowed_fields: ['id'], allowed_tables: ['customers'], max_rows: 10 },
      effects: { type: 'READ' as const },
    };
    const childWidened = {
      ...parentCap,
      id: 'c1',
      constraints: { allowed_fields: ['id'], allowed_tables: ['customers', 'admin_secrets'], max_rows: 10 },
    };
    const childUnbounded = {
      ...parentCap,
      id: 'c2',
      constraints: { allowed_fields: ['id'], max_rows: 10 },
    };
    assert.equal(isAttenuated(childWidened, parentCap), false);
    assert.equal(isAttenuated(childUnbounded, parentCap), false);
  });

  it('rejects complementary comparison SQL tautologies while allowing valid OR predicates', () => {
    for (const sql of [
      'SELECT id FROM customers WHERE id = 1 OR id != 1',
      'SELECT id FROM customers WHERE id = 1 OR id <> 1',
      'SELECT id FROM customers WHERE id < 5 OR id >= 5',
      'SELECT id FROM customers WHERE id < 5 OR 5 <= id',
      'SELECT id FROM customers WHERE id > 5 OR id <= 5',
      'SELECT id FROM customers WHERE id = 1 OR 1 != id',
      "SELECT id FROM customers WHERE name LIKE 'a%' OR name NOT LIKE 'a%'",
      "SELECT id FROM customers WHERE name ILIKE 'a%' OR name NOT ILIKE 'a%'",
    ]) {
      assert.throws(
        () =>
          narrowSelect(sql, {
            allowed_fields: ['id', 'name'],
            max_rows: 10,
          }),
        (e: unknown) => e instanceof BoundaryError && e.code === 'TransformationError',
        `Expected complementary comparison tautology rejection: ${sql}`,
      );
    }

    const ok = narrowSelect('SELECT id FROM customers WHERE id = 1 OR id = 2', {
      allowed_fields: ['id'],
      max_rows: 10,
    });
    assert.equal(ok.effective_sql, 'SELECT id FROM customers WHERE id = 1 OR id = 2 LIMIT 10');
  });

  it('rejects <=/>=, overlapping range, IN/NOT IN, BETWEEN/NOT BETWEEN tautologies, and unknown wildcard qualifiers while preserving quoted identifiers', () => {
    for (const sql of [
      'SELECT id FROM customers WHERE id <= 5 OR id >= 5',
      'SELECT id FROM customers WHERE id > 1 OR id < 2',
      'SELECT id FROM customers WHERE id >= 10 OR id <= 10',
      'SELECT id FROM customers WHERE id != 1 OR id != 2',
      'SELECT id FROM customers WHERE id <> 1 OR id <> 2',
      'SELECT id FROM customers WHERE id <= 5 OR id != 5',
      'SELECT id FROM customers WHERE id >= 5 OR id != 5',
      'SELECT id FROM customers WHERE id IN (1, 2) OR id NOT IN (1, 2)',
      'SELECT id FROM customers WHERE id IN (2, 1) OR id NOT IN (1, 2)',
      'SELECT id FROM customers WHERE id BETWEEN 1 AND 5 OR id NOT BETWEEN 1 AND 5',
      'SELECT other.* FROM customers AS c',
    ]) {
      assert.throws(
        () => narrowSelect(sql, { allowed_fields: ['id'], max_rows: 10 }),
        (e: unknown) => e instanceof BoundaryError && e.code === 'TransformationError',
        `Expected rejection for: ${sql}`,
      );
    }

    const quoted = narrowSelect('SELECT "user" FROM "order" WHERE "user" = $1', {
      allowed_fields: ['user'],
      max_rows: 10,
    });
    assert.equal(quoted.effective_sql, 'SELECT "user" FROM "order" WHERE "user" = $1 LIMIT 10');
  });
});
