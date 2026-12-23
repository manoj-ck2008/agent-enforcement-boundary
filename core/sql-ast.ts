// Zero-dependency SQL lexer, recursive-descent SELECT AST parser, three-valued
// tautology/constant prover, and canonical serializer. Fails closed on any unsupported construct.
import { Errors } from './errors.js';

export type SqlTokenKind =
  | 'ident'
  | 'quoted_ident'
  | 'string'
  | 'number'
  | 'param'
  | 'op'
  | 'star'
  | 'comma'
  | 'dot'
  | 'lparen'
  | 'rparen'
  | 'semicolon';

export interface SqlToken {
  kind: SqlTokenKind;
  value: string;
  upper: string;
  pos: number;
}

const SYSTEM_SCHEMAS = new Set([
  'pg_catalog',
  'information_schema',
  'pg_toast',
  'mysql',
  'performance_schema',
  'sys',
]);

const SYSTEM_TABLES = new Set([
  'sqlite_master',
  'sqlite_schema',
  'sqlite_temp_master',
  'pg_shadow',
  'pg_authid',
  'pg_roles',
  'pg_stat_activity',
  'pg_settings',
]);

const SYSTEM_COLUMNS = new Set([
  'xmin',
  'xmax',
  'cmin',
  'cmax',
  'ctid',
  'tableoid',
  'oid',
  '_rowid_',
  'rowid',
]);

export function tokenizeSql(sql: string): SqlToken[] {
  if (typeof sql !== 'string') throw Errors.transform('refusing: SQL must be a string');
  if (Buffer.byteLength(sql, 'utf8') > 8192) throw Errors.transform('refusing: SQL exceeds 8KB bound (DoS guard)');

  const tokens: SqlToken[] = [];
  let i = 0;
  const n = sql.length;

  while (i < n) {
    const ch = sql[i];

    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i++;
      continue;
    }

    if (ch === '-' && sql[i + 1] === '-') {
      throw Errors.transform('refusing: forbidden construct inline comment -- (fail-closed, I2)');
    }
    if (ch === '/' && sql[i + 1] === '*') {
      throw Errors.transform('refusing: forbidden construct block comment /* */ (fail-closed, I2)');
    }

    if (ch === "'") {
      const start = i;
      i++;
      let val = '';
      let closed = false;
      while (i < n) {
        if (sql[i] === '\\') {
          throw Errors.transform('refusing: backslash escape in SQL string literal (use standard doubled quotes)');
        }
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") {
            val += "'";
            i += 2;
            continue;
          }
          i++;
          closed = true;
          break;
        }
        val += sql[i++];
      }
      if (!closed) throw Errors.transform('refusing: unterminated string literal');
      tokens.push({ kind: 'string', value: val, upper: val.toUpperCase(), pos: start });
      continue;
    }

    if (ch === '"') {
      const start = i;
      i++;
      let val = '';
      let closed = false;
      while (i < n) {
        if (sql[i] === '"') {
          if (sql[i + 1] === '"') {
            val += '"';
            i += 2;
            continue;
          }
          i++;
          closed = true;
          break;
        }
        val += sql[i++];
      }
      if (!closed || val.length === 0) throw Errors.transform('refusing: invalid double-quoted identifier');
      tokens.push({ kind: 'quoted_ident', value: val, upper: val.toUpperCase(), pos: start });
      continue;
    }

    if (ch === '$') {
      const start = i;
      const m = /^\$([1-9]\d{0,3})\b/.exec(sql.slice(i));
      if (!m) {
        throw Errors.transform('refusing: dollar-quoted string or invalid parameter token');
      }
      i += m[0].length;
      tokens.push({ kind: 'param', value: m[0], upper: m[0], pos: start });
      continue;
    }

    if (ch === '?') {
      tokens.push({ kind: 'param', value: '?', upper: '?', pos: i });
      i++;
      continue;
    }

    if (ch === ':') {
      if (sql[i + 1] === ':') {
        throw Errors.transform('refusing: PostgreSQL type-cast operator :: denied');
      }
      const start = i;
      const m = /^:[A-Za-z_][A-Za-z0-9_]{0,63}/.exec(sql.slice(i));
      if (!m) throw Errors.transform('refusing: invalid named parameter');
      i += m[0].length;
      tokens.push({ kind: 'param', value: m[0], upper: m[0].toUpperCase(), pos: start });
      continue;
    }

    if (
      (ch >= '0' && ch <= '9') ||
      (ch === '-' &&
        sql[i + 1] >= '0' &&
        sql[i + 1] <= '9' &&
        (tokens.length === 0 || ['op', 'lparen', 'comma', 'ident'].includes(tokens[tokens.length - 1].kind)))
    ) {
      const start = i;
      if (ch === '-') i++;
      while (i < n && sql[i] >= '0' && sql[i] <= '9') i++;
      if (sql[i] === '.' && sql[i + 1] >= '0' && sql[i + 1] <= '9') {
        i++;
        while (i < n && sql[i] >= '0' && sql[i] <= '9') i++;
      }
      if (i < n && /[A-Za-z_]/.test(sql[i])) {
        throw Errors.transform(`refusing: malformed numeric token near position ${start}`);
      }
      const raw = sql.slice(start, i);
      tokens.push({ kind: 'number', value: raw, upper: raw, pos: start });
      continue;
    }

    if (ch === '!' && sql[i + 1] === '=') {
      tokens.push({ kind: 'op', value: '!=', upper: '!=', pos: i });
      i += 2;
      continue;
    }
    if (ch === '<' && sql[i + 1] === '>') {
      tokens.push({ kind: 'op', value: '<>', upper: '<>', pos: i });
      i += 2;
      continue;
    }
    if ((ch === '<' || ch === '>') && sql[i + 1] === '=') {
      const v = sql.slice(i, i + 2);
      tokens.push({ kind: 'op', value: v, upper: v, pos: i });
      i += 2;
      continue;
    }
    if (ch === '=' || ch === '<' || ch === '>') {
      tokens.push({ kind: 'op', value: ch, upper: ch, pos: i });
      i++;
      continue;
    }

    if (ch === '*') { tokens.push({ kind: 'star', value: '*', upper: '*', pos: i++ }); continue; }
    if (ch === ',') { tokens.push({ kind: 'comma', value: ',', upper: ',', pos: i++ }); continue; }
    if (ch === '.') { tokens.push({ kind: 'dot', value: '.', upper: '.', pos: i++ }); continue; }
    if (ch === '(') { tokens.push({ kind: 'lparen', value: '(', upper: '(', pos: i++ }); continue; }
    if (ch === ')') { tokens.push({ kind: 'rparen', value: ')', upper: ')', pos: i++ }); continue; }
    if (ch === ';') { tokens.push({ kind: 'semicolon', value: ';', upper: ';', pos: i++ }); continue; }

    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch === '_') {
      const start = i;
      i++;
      while (
        i < n &&
        ((sql[i] >= 'A' && sql[i] <= 'Z') ||
          (sql[i] >= 'a' && sql[i] <= 'z') ||
          (sql[i] >= '0' && sql[i] <= '9') ||
          sql[i] === '_')
      ) {
        i++;
      }
      const raw = sql.slice(start, i);
      tokens.push({ kind: 'ident', value: raw, upper: raw.toUpperCase(), pos: start });
      continue;
    }

    throw Errors.transform(`refusing: unsupported SQL character '${ch}' at position ${i}`);
  }

  return tokens;
}

export interface ColumnRefAst {
  kind: 'column';
  table?: string;
  column: string;
  quoted?: boolean;
}

export interface LiteralValueAst {
  kind: 'literal';
  valueType: 'string' | 'number' | 'boolean' | 'null';
  value: string | number | boolean | null;
}

export interface ParamValueAst {
  kind: 'param';
  raw: string;
}

export type OperandAst = ColumnRefAst | LiteralValueAst | ParamValueAst;

export type ExprAst =
  | { kind: 'and'; left: ExprAst; right: ExprAst }
  | { kind: 'or'; left: ExprAst; right: ExprAst }
  | { kind: 'not'; expr: ExprAst }
  | { kind: 'paren'; expr: ExprAst }
  | { kind: 'bool'; value: boolean }
  | { kind: 'cmp'; op: '=' | '!=' | '<>' | '<' | '<=' | '>' | '>=' | 'LIKE' | 'ILIKE' | 'NOT LIKE' | 'NOT ILIKE'; left: OperandAst; right: OperandAst }
  | { kind: 'is'; negated: boolean; left: OperandAst; target: 'NULL' | 'TRUE' | 'FALSE' }
  | { kind: 'in'; negated: boolean; left: OperandAst; items: (LiteralValueAst | ParamValueAst)[] }
  | { kind: 'between'; negated: boolean; left: OperandAst; low: OperandAst; high: OperandAst };

export interface SelectColumnItemAst {
  table?: string;
  column: string;
  alias?: string;
  quoted?: boolean;
  tableQuoted?: boolean;
  aliasQuoted?: boolean;
}

export interface OrderByItemAst {
  table?: string;
  column: string;
  direction: 'ASC' | 'DESC';
  quoted?: boolean;
  tableQuoted?: boolean;
}

export interface SelectAst {
  distinct: boolean;
  columns: '*' | SelectColumnItemAst[];
  from: { schema?: string; table: string; alias?: string; schemaQuoted?: boolean; tableQuoted?: boolean; aliasQuoted?: boolean };
  where?: ExprAst;
  orderBy: OrderByItemAst[];
  limit?: number;
  offset?: number;
}

const FORBIDDEN_CLAUSE_KEYWORDS = new Map<string, string>([
  ['UNION', 'UNION'],
  ['INTERSECT', 'INTERSECT'],
  ['EXCEPT', 'EXCEPT'],
  ['JOIN', 'JOIN'],
  ['INNER', 'JOIN'],
  ['LEFT', 'JOIN'],
  ['RIGHT', 'JOIN'],
  ['FULL', 'JOIN'],
  ['CROSS', 'JOIN'],
  ['NATURAL', 'JOIN'],
  ['INTO', 'INTO'],
  ['GROUP', 'GROUP BY'],
  ['HAVING', 'HAVING'],
  ['WINDOW', 'WINDOW'],
  ['FOR', 'FOR UPDATE/SHARE'],
  ['FETCH', 'FETCH'],
  ['LATERAL', 'LATERAL'],
  ['VALUES', 'VALUES'],
  ['RETURNING', 'RETURNING'],
  ['COPY', 'COPY'],
  ['EXEC', 'EXEC'],
  ['EXECUTE', 'EXEC'],
]);

const RESERVED_WORDS = new Set([
  'SELECT', 'DISTINCT', 'FROM', 'WHERE', 'AND', 'OR', 'NOT', 'IN', 'BETWEEN',
  'IS', 'NULL', 'TRUE', 'FALSE', 'LIKE', 'ILIKE', 'ORDER', 'BY', 'ASC', 'DESC',
  'LIMIT', 'OFFSET', 'AS', 'ON', 'USING', 'CASE', 'WHEN', 'THEN', 'ELSE', 'END',
  'EXISTS', 'ALL', 'ANY', 'SOME', 'CAST', 'OVER', 'WITH',
  ...FORBIDDEN_CLAUSE_KEYWORDS.keys(),
]);

function validateIdentName(name: string, context: string): void {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw Errors.transform(`refusing: invalid ${context} identifier '${name}'`);
  }
}

function assertNotSystemColumn(col: string): void {
  if (SYSTEM_COLUMNS.has(col.toLowerCase())) {
    throw Errors.transform(`refusing: system catalog column '${col}' denied (fail-closed, I2)`);
  }
}

class SelectParser {
  private idx = 0;
  constructor(
    private readonly tokens: SqlToken[],
    private readonly allowDoubleQuotedLiteralsInWhere = false,
  ) {}

  private peek(offset = 0): SqlToken | undefined {
    return this.tokens[this.idx + offset];
  }

  private consume(): SqlToken {
    const t = this.tokens[this.idx++];
    if (!t) throw Errors.transform('refusing: unexpected end of SQL statement');
    return t;
  }

  private isKeyword(kw: string, offset = 0): boolean {
    const t = this.peek(offset);
    return !!t && t.kind === 'ident' && t.upper === kw;
  }

  private expectKeyword(kw: string): void {
    const t = this.peek();
    if (!t || t.kind !== 'ident' || t.upper !== kw) {
      this.checkForbiddenToken(t);
      throw Errors.transform(`refusing: expected ${kw}, got '${t?.value ?? 'EOF'}'`);
    }
    this.idx++;
  }

  private checkForbiddenToken(t?: SqlToken, allowTrailingSemicolon = false): void {
    if (!t) return;
    if (t.kind === 'semicolon') {
      if (!allowTrailingSemicolon) {
        throw Errors.transform('refusing: multiple SQL statements denied (fail-closed, I2)');
      }
      return;
    }
    if (t.kind === 'ident') {
      const label = FORBIDDEN_CLAUSE_KEYWORDS.get(t.upper);
      if (label) {
        throw Errors.transform(`refusing: forbidden construct ${label} (fail-closed, I2)`);
      }
      if (t.upper === 'WITH') {
        throw Errors.transform('refusing: forbidden construct CTE WITH (fail-closed, I2)');
      }
      if (
        t.upper === 'INSERT' ||
        t.upper === 'UPDATE' ||
        t.upper === 'DELETE' ||
        t.upper === 'DROP' ||
        t.upper === 'ALTER' ||
        t.upper === 'TRUNCATE' ||
        t.upper === 'CREATE' ||
        t.upper === 'GRANT'
      ) {
        throw Errors.transform(`refusing: non-SELECT statement ${t.upper} denied (fail-closed, I2)`);
      }
    }
  }

  private parseIdentifier(context: string): string {
    return this.parseIdentifierWithMeta(context).name;
  }

  private parseIdentifierWithMeta(context: string): { name: string; quoted: boolean } {
    const t = this.peek();
    if (!t) throw Errors.transform(`refusing: expected ${context} identifier, got EOF`);
    this.checkForbiddenToken(t);
    if (t.kind === 'ident') {
      if (RESERVED_WORDS.has(t.upper)) {
        throw Errors.transform(`refusing: unexpected keyword '${t.value}' where ${context} identifier expected`);
      }
      this.idx++;
      validateIdentName(t.value, context);
      return { name: t.value, quoted: false };
    }
    if (t.kind === 'quoted_ident') {
      this.idx++;
      validateIdentName(t.value, context);
      return { name: t.value, quoted: true };
    }
    throw Errors.transform(`refusing: invalid ${context} token '${t.value}'`);
  }

  parseStatement(): SelectAst {
    if (this.tokens.length === 0) {
      throw Errors.transform('refusing: empty SQL statement');
    }
    this.checkForbiddenToken(this.peek());
    this.expectKeyword('SELECT');

    let distinct = false;
    if (this.isKeyword('DISTINCT')) {
      this.consume();
      if (this.isKeyword('ON')) {
        throw Errors.transform('refusing: DISTINCT ON is not supported');
      }
      distinct = true;
    }

    const parsedProjection = this.parseProjection();
    const columns = parsedProjection.columns;
    this.expectKeyword('FROM');
    const from = this.parseFrom();

    if (this.peek()?.kind === 'comma') {
      throw Errors.transform('refusing: forbidden construct JOIN (comma cross-join denied, I2)');
    }
    this.checkForbiddenToken(this.peek(), true);

    let where: ExprAst | undefined;
    if (this.isKeyword('WHERE')) {
      this.consume();
      where = this.parseOrExpr();
    }

    this.checkForbiddenToken(this.peek(), true);

    const orderBy: OrderByItemAst[] = [];
    if (this.isKeyword('ORDER')) {
      this.consume();
      this.expectKeyword('BY');
      orderBy.push(...this.parseOrderByList());
    }

    this.checkForbiddenToken(this.peek(), true);

    let limit: number | undefined;
    if (this.isKeyword('LIMIT')) {
      this.consume();
      limit = this.parseNonNegativeInt('LIMIT');
    }

    let offset: number | undefined;
    if (this.isKeyword('OFFSET')) {
      this.consume();
      offset = this.parseNonNegativeInt('OFFSET');
    }

    if (this.peek()?.kind === 'semicolon') {
      this.consume();
    }

    if (this.peek() !== undefined) {
      const extra = this.peek()!;
      this.checkForbiddenToken(extra);
      throw Errors.transform(`refusing: unexpected trailing SQL token '${extra.value}' (multiple statements or unsupported clause denied)`);
    }

    const validQualifiers = new Set<string>([from.table.toLowerCase()]);
    if (from.alias) validQualifiers.add(from.alias.toLowerCase());
    if (parsedProjection.wildcardTable && !validQualifiers.has(parsedProjection.wildcardTable.toLowerCase())) {
      throw Errors.transform(`refusing: unknown table qualifier '${parsedProjection.wildcardTable}' in SELECT *`);
    }
    if (columns !== '*') {
      for (const c of columns) {
        if (c.table && !validQualifiers.has(c.table.toLowerCase())) {
          throw Errors.transform(`refusing: unknown table qualifier '${c.table}' in SELECT`);
        }
      }
    }
    if (where) validateExprQualifiers(where, validQualifiers);
    for (const o of orderBy) {
      if (o.table && !validQualifiers.has(o.table.toLowerCase())) {
        throw Errors.transform(`refusing: unknown table qualifier '${o.table}' in ORDER BY`);
      }
    }

    if (where) assertNoTautology(where);

    return { distinct, columns, from, where, orderBy, limit, offset };
  }

  private parseNonNegativeInt(clause: string): number {
    const t = this.peek();
    if (!t || t.kind !== 'number' || !/^\d+$/.test(t.value)) {
      throw Errors.transform(`refusing: ${clause} requires a non-negative integer literal`);
    }
    this.consume();
    const n = Number(t.value);
    if (!Number.isSafeInteger(n) || n < 0) {
      throw Errors.transform(`refusing: invalid ${clause} integer`);
    }
    return n;
  }

  private parseProjection(): { columns: '*' | SelectColumnItemAst[]; wildcardTable?: string } {
    if (this.peek()?.kind === 'star') {
      this.consume();
      if (this.peek()?.kind === 'comma') {
        throw Errors.transform('refusing: mixing * with extra SELECT expressions denied');
      }
      return { columns: '*' };
    }

    const items: SelectColumnItemAst[] = [];
    while (true) {
      if (this.peek()?.kind === 'lparen' && this.isKeyword('SELECT', 1)) {
        throw Errors.transform('refusing: forbidden construct sub-SELECT (fail-closed, I2)');
      }
      const firstMeta = this.parseIdentifierWithMeta('column');
      const first = firstMeta.name;
      if (this.peek()?.kind === 'lparen') {
        throw Errors.transform(`refusing: SQL function call ${first}() denied in SELECT (fail-closed, I2)`);
      }

      let table: string | undefined;
      let tableQuoted: boolean | undefined;
      let column = first;
      let quoted = firstMeta.quoted;
      if (this.peek()?.kind === 'dot') {
        this.consume();
        if (this.peek()?.kind === 'star') {
          this.consume();
          if (items.length > 0 || this.peek()?.kind === 'comma') {
            throw Errors.transform('refusing: qualified wildcard cannot be combined with extra expressions');
          }
          return { columns: '*', wildcardTable: first };
        }
        table = first;
        tableQuoted = firstMeta.quoted;
        const colMeta = this.parseIdentifierWithMeta('column');
        column = colMeta.name;
        quoted = colMeta.quoted;
      }
      assertNotSystemColumn(column);

      let alias: string | undefined;
      let aliasQuoted: boolean | undefined;
      if (this.isKeyword('AS')) {
        this.consume();
        const aliasMeta = this.parseIdentifierWithMeta('column alias');
        alias = aliasMeta.name;
        aliasQuoted = aliasMeta.quoted;
      }

      items.push({
        table,
        column,
        ...(quoted ? { quoted: true } : {}),
        ...(tableQuoted ? { tableQuoted: true } : {}),
        ...(alias ? { alias } : {}),
        ...(aliasQuoted ? { aliasQuoted: true } : {}),
      });

      if (this.peek()?.kind === 'comma') {
        this.consume();
        continue;
      }
      break;
    }

    return { columns: items };
  }

  private parseFrom(): { schema?: string; table: string; alias?: string; schemaQuoted?: boolean; tableQuoted?: boolean; aliasQuoted?: boolean } {
    if (this.peek()?.kind === 'lparen') {
      if (this.isKeyword('SELECT', 1)) {
        throw Errors.transform('refusing: forbidden construct sub-SELECT (fail-closed, I2)');
      }
      throw Errors.transform('refusing: derived table expression in FROM denied');
    }

    const firstMeta = this.parseIdentifierWithMeta('table');
    const first = firstMeta.name;
    if (this.peek()?.kind === 'lparen') {
      throw Errors.transform(`refusing: table function ${first}() denied in FROM`);
    }

    let schema: string | undefined;
    let schemaQuoted: boolean | undefined;
    let table = first;
    let tableQuoted = firstMeta.quoted;
    if (this.peek()?.kind === 'dot') {
      this.consume();
      schema = first;
      schemaQuoted = firstMeta.quoted;
      const tblMeta = this.parseIdentifierWithMeta('table');
      table = tblMeta.name;
      tableQuoted = tblMeta.quoted;
      if (this.peek()?.kind === 'dot') {
        throw Errors.transform('refusing: cross-database 3-part table reference denied');
      }
    }

    if (schema && SYSTEM_SCHEMAS.has(schema.toLowerCase())) {
      throw Errors.transform(`refusing: system catalog schema '${schema}' denied`);
    }
    if (SYSTEM_TABLES.has(table.toLowerCase())) {
      throw Errors.transform(`refusing: system catalog table '${table}' denied`);
    }

    let alias: string | undefined;
    let aliasQuoted: boolean | undefined;
    if (this.isKeyword('AS')) {
      this.consume();
      const aliasMeta = this.parseIdentifierWithMeta('table alias');
      alias = aliasMeta.name;
      aliasQuoted = aliasMeta.quoted;
    } else {
      const next = this.peek();
      if (next && next.kind === 'ident' && !RESERVED_WORDS.has(next.upper)) {
        const aliasMeta = this.parseIdentifierWithMeta('table alias');
        alias = aliasMeta.name;
        aliasQuoted = aliasMeta.quoted;
      }
    }

    return {
      ...(schema ? { schema } : {}),
      ...(schemaQuoted ? { schemaQuoted: true } : {}),
      table,
      ...(tableQuoted ? { tableQuoted: true } : {}),
      ...(alias ? { alias } : {}),
      ...(aliasQuoted ? { aliasQuoted: true } : {}),
    };
  }

  private parseOrderByList(): OrderByItemAst[] {
    const list: OrderByItemAst[] = [];
    while (true) {
      const firstMeta = this.parseIdentifierWithMeta('ORDER BY column');
      const first = firstMeta.name;
      if (this.peek()?.kind === 'lparen') {
        throw Errors.transform(`refusing: SQL function call ${first}() denied in ORDER BY`);
      }
      let table: string | undefined;
      let tableQuoted: boolean | undefined;
      let column = first;
      let quoted = firstMeta.quoted;
      if (this.peek()?.kind === 'dot') {
        this.consume();
        table = first;
        tableQuoted = firstMeta.quoted;
        const colMeta = this.parseIdentifierWithMeta('ORDER BY column');
        column = colMeta.name;
        quoted = colMeta.quoted;
      }
      assertNotSystemColumn(column);

      let direction: 'ASC' | 'DESC' = 'ASC';
      if (this.isKeyword('ASC')) {
        this.consume();
        direction = 'ASC';
      } else if (this.isKeyword('DESC')) {
        this.consume();
        direction = 'DESC';
      }

      list.push({
        ...(table ? { table } : {}),
        ...(tableQuoted ? { tableQuoted: true } : {}),
        column,
        ...(quoted ? { quoted: true } : {}),
        direction,
      });
      if (this.peek()?.kind === 'comma') {
        this.consume();
        continue;
      }
      break;
    }
    return list;
  }

  parseOrExpr(): ExprAst {
    let left = this.parseAndExpr();
    while (this.isKeyword('OR')) {
      this.consume();
      const right = this.parseAndExpr();
      left = { kind: 'or', left, right };
    }
    return left;
  }

  private parseAndExpr(): ExprAst {
    let left = this.parseNotExpr();
    while (this.isKeyword('AND')) {
      this.consume();
      const right = this.parseNotExpr();
      left = { kind: 'and', left, right };
    }
    return left;
  }

  private parseNotExpr(): ExprAst {
    if (this.isKeyword('NOT')) {
      this.consume();
      return { kind: 'not', expr: this.parseNotExpr() };
    }
    return this.parsePredicate();
  }

  private parsePredicate(): ExprAst {
    const t = this.peek();
    if (!t) throw Errors.transform('refusing: unexpected end of WHERE clause');
    this.checkForbiddenToken(t);

    if (this.isKeyword('EXISTS')) {
      throw Errors.transform('refusing: forbidden construct sub-SELECT (EXISTS denied, I2)');
    }

    if (t.kind === 'lparen') {
      if (this.isKeyword('SELECT', 1) || this.isKeyword('WITH', 1)) {
        throw Errors.transform('refusing: forbidden construct sub-SELECT (fail-closed, I2)');
      }
      this.consume();
      const inner = this.parseOrExpr();
      if (this.peek()?.kind !== 'rparen') {
        this.checkForbiddenToken(this.peek());
        throw Errors.transform('refusing: unclosed parenthesis in WHERE clause');
      }
      this.consume();
      return { kind: 'paren', expr: inner };
    }

    const left = this.parseOperand(false);

    const next = this.peek();
    if (
      !next ||
      next.kind === 'rparen' ||
      next.kind === 'semicolon' ||
      this.isKeyword('AND') ||
      this.isKeyword('OR') ||
      this.isKeyword('ORDER') ||
      this.isKeyword('LIMIT') ||
      this.isKeyword('OFFSET')
    ) {
      if (left.kind === 'literal' && left.valueType === 'boolean') {
        return { kind: 'bool', value: left.value as boolean };
      }
      throw Errors.transform('refusing: bare non-comparison expression in WHERE denied');
    }

    this.checkForbiddenToken(next);

    if (this.isKeyword('IS')) {
      this.consume();
      let negated = false;
      if (this.isKeyword('NOT')) {
        this.consume();
        negated = true;
      }
      if (this.isKeyword('NULL')) {
        this.consume();
        return { kind: 'is', negated, left, target: 'NULL' };
      }
      if (this.isKeyword('TRUE')) {
        this.consume();
        return { kind: 'is', negated, left, target: 'TRUE' };
      }
      if (this.isKeyword('FALSE')) {
        this.consume();
        return { kind: 'is', negated, left, target: 'FALSE' };
      }
      throw Errors.transform('refusing: IS must be followed by [NOT] NULL|TRUE|FALSE');
    }

    let negatedOp = false;
    if (this.isKeyword('NOT')) {
      this.consume();
      negatedOp = true;
    }

    if (this.isKeyword('IN')) {
      this.consume();
      if (this.peek()?.kind !== 'lparen') {
        throw Errors.transform('refusing: IN requires parenthesized literal list');
      }
      this.consume();
      if (this.isKeyword('SELECT') || this.isKeyword('WITH')) {
        throw Errors.transform('refusing: forbidden construct sub-SELECT (fail-closed, I2)');
      }
      const items: (LiteralValueAst | ParamValueAst)[] = [];
      while (true) {
        const item = this.parseOperand(true);
        if (item.kind === 'column') {
          throw Errors.transform('refusing: IN list items must be literals or parameters');
        }
        items.push(item);
        if (this.peek()?.kind === 'comma') {
          this.consume();
          continue;
        }
        break;
      }
      if (this.peek()?.kind !== 'rparen') {
        throw Errors.transform('refusing: unclosed IN (...) list');
      }
      this.consume();
      return { kind: 'in', negated: negatedOp, left, items };
    }

    if (this.isKeyword('BETWEEN')) {
      this.consume();
      const low = this.parseOperand(true);
      this.expectKeyword('AND');
      const high = this.parseOperand(true);
      return { kind: 'between', negated: negatedOp, left, low, high };
    }

    if (this.isKeyword('LIKE') || this.isKeyword('ILIKE')) {
      const kw = this.consume().upper as 'LIKE' | 'ILIKE';
      const right = this.parseOperand(true);
      const op = (negatedOp ? `NOT ${kw}` : kw) as 'LIKE' | 'ILIKE' | 'NOT LIKE' | 'NOT ILIKE';
      return { kind: 'cmp', op, left, right };
    }

    if (negatedOp) {
      throw Errors.transform('refusing: unexpected NOT modifier in WHERE predicate');
    }

    if (next.kind === 'op') {
      const op = this.consume().value as '=' | '!=' | '<>' | '<' | '<=' | '>' | '>=';
      if (this.peek()?.kind === 'lparen' && this.isKeyword('SELECT', 1)) {
        throw Errors.transform('refusing: forbidden construct sub-SELECT (fail-closed, I2)');
      }
      const right = this.parseOperand(true);
      return { kind: 'cmp', op, left, right };
    }

    throw Errors.transform(`refusing: unsupported operator or clause '${next.value}' in WHERE`);
  }

  private parseOperand(isRightHandSide: boolean): OperandAst {
    const t = this.peek();
    if (!t) throw Errors.transform('refusing: expected operand in WHERE');
    this.checkForbiddenToken(t);

    if (t.kind === 'string') {
      this.consume();
      return { kind: 'literal', valueType: 'string', value: t.value };
    }
    if (t.kind === 'number') {
      this.consume();
      return { kind: 'literal', valueType: 'number', value: Number(t.value) };
    }
    if (t.kind === 'param') {
      this.consume();
      return { kind: 'param', raw: t.value };
    }
    if (t.kind === 'quoted_ident' && this.allowDoubleQuotedLiteralsInWhere && isRightHandSide) {
      this.consume();
      return { kind: 'literal', valueType: 'string', value: t.value };
    }
    if (t.kind === 'ident') {
      if (t.upper === 'TRUE' || t.upper === 'FALSE') {
        this.consume();
        return { kind: 'literal', valueType: 'boolean', value: t.upper === 'TRUE' };
      }
      if (t.upper === 'NULL') {
        this.consume();
        return { kind: 'literal', valueType: 'null', value: null };
      }
      if (
        t.upper === 'CURRENT_USER' ||
        t.upper === 'SESSION_USER' ||
        t.upper === 'SYSTEM_USER' ||
        t.upper === 'CURRENT_ROLE'
      ) {
        throw Errors.transform(`refusing: session info identifier ${t.upper} denied`);
      }
      if (RESERVED_WORDS.has(t.upper)) {
        throw Errors.transform(`refusing: unexpected keyword '${t.value}' as operand`);
      }
      const first = this.consume().value;
      if (this.peek()?.kind === 'lparen') {
        throw Errors.transform(`refusing: SQL function call ${first}() denied in WHERE (fail-closed, I2)`);
      }
      if (this.peek()?.kind === 'dot') {
        this.consume();
        const col = this.parseIdentifier('column');
        assertNotSystemColumn(col);
        return { kind: 'column', table: first, column: col };
      }
      assertNotSystemColumn(first);
      return { kind: 'column', column: first };
    }
    if (t.kind === 'quoted_ident') {
      const first = this.consume().value;
      if (this.peek()?.kind === 'dot') {
        this.consume();
        const colMeta = this.parseIdentifierWithMeta('column');
        assertNotSystemColumn(colMeta.name);
        return { kind: 'column', table: first, column: colMeta.name, quoted: colMeta.quoted };
      }
      assertNotSystemColumn(first);
      return { kind: 'column', column: first, quoted: true };
    }

    throw Errors.transform(`refusing: unsupported operand '${t.value}' in WHERE`);
  }
}

function validateExprQualifiers(expr: ExprAst, validQualifiers: Set<string>): void {
  const checkOp = (o: OperandAst) => {
    if (o.kind === 'column' && o.table && !validQualifiers.has(o.table.toLowerCase())) {
      throw Errors.transform(`refusing: unknown table qualifier '${o.table}' in WHERE`);
    }
  };
  switch (expr.kind) {
    case 'and':
    case 'or':
      validateExprQualifiers(expr.left, validQualifiers);
      validateExprQualifiers(expr.right, validQualifiers);
      break;
    case 'not':
    case 'paren':
      validateExprQualifiers(expr.expr, validQualifiers);
      break;
    case 'cmp':
      checkOp(expr.left);
      checkOp(expr.right);
      break;
    case 'is':
    case 'in':
      checkOp(expr.left);
      break;
    case 'between':
      checkOp(expr.left);
      checkOp(expr.low);
      checkOp(expr.high);
      break;
    case 'bool':
      break;
  }
}

function sameOperand(a: OperandAst, b: OperandAst): boolean {
  if (a.kind === 'column' && b.kind === 'column') {
    // simple-select-v2 operates on a single FROM table, so `c.id` and `id` always alias the same column.
    return a.column.toLowerCase() === b.column.toLowerCase();
  }
  if (a.kind === 'param' && b.kind === 'param' && a.raw !== '?') {
    return a.raw.toLowerCase() === b.raw.toLowerCase();
  }
  if (a.kind === 'literal' && b.kind === 'literal') {
    if (a.valueType === 'null' || b.valueType === 'null') return false;
    return a.valueType === b.valueType && a.value === b.value;
  }
  return false;
}

function evalConstantComparison(op: string, left: LiteralValueAst, right: LiteralValueAst): boolean {
  if (left.valueType === 'null' || right.valueType === 'null') return false;
  const lv = left.value;
  const rv = right.value;
  if (typeof lv === 'number' && typeof rv === 'number') {
    switch (op) {
      case '=': return lv === rv;
      case '!=':
      case '<>': return lv !== rv;
      case '<': return lv < rv;
      case '<=': return lv <= rv;
      case '>': return lv > rv;
      case '>=': return lv >= rv;
      default: return false;
    }
  }
  const ls = String(lv);
  const rs = String(rv);
  switch (op) {
    case '=': return ls === rs;
    case '!=':
    case '<>': return ls !== rs;
    case '<': return ls < rs;
    case '<=': return ls <= rs;
    case '>': return ls > rs;
    case '>=': return ls >= rs;
    default: return false;
  }
}

function unwrapParen(expr: ExprAst): ExprAst {
  let cur = expr;
  while (cur.kind === 'paren') cur = cur.expr;
  return cur;
}

function flattenOrDisjuncts(expr: ExprAst, out: ExprAst[] = []): ExprAst[] {
  const u = unwrapParen(expr);
  if (u.kind === 'or') {
    flattenOrDisjuncts(u.left, out);
    flattenOrDisjuncts(u.right, out);
  } else {
    out.push(u);
  }
  return out;
}

type CmpExprAst = Extract<ExprAst, { kind: 'cmp' }>;
type CmpOp = CmpExprAst['op'];

function flipCmpOp(op: CmpOp): CmpOp | null {
  switch (op) {
    case '=':
    case '!=':
    case '<>':
      return op;
    case '<':
      return '>';
    case '<=':
      return '>=';
    case '>':
      return '<';
    case '>=':
      return '<=';
    default:
      return null;
  }
}

function canonicalizeCmp(expr: CmpExprAst): CmpExprAst {
  const flipped = flipCmpOp(expr.op);
  if (flipped && expr.left.kind === 'literal' && expr.right.kind !== 'literal') {
    return { kind: 'cmp', op: flipped, left: expr.right, right: expr.left };
  }
  return expr;
}

function isComplementaryCmpOp(opA: CmpOp, opB: CmpOp): boolean {
  const matches = (x: CmpOp, y: CmpOp) =>
    (x === '=' && (y === '!=' || y === '<>')) ||
    (x === '<' && y === '>=') ||
    (x === '>' && y === '<=') ||
    (x === '<=' && y === '>=') ||
    (x === 'LIKE' && y === 'NOT LIKE') ||
    (x === 'ILIKE' && y === 'NOT ILIKE');
  return matches(opA, opB) || matches(opB, opA);
}

function asNumericRange(expr: CmpExprAst): { col: OperandAst; op: '<' | '<=' | '>' | '>='; val: number } | null {
  const c = canonicalizeCmp(expr);
  if (c.right.kind !== 'literal' || c.right.valueType !== 'number') return null;
  if (c.op !== '<' && c.op !== '<=' && c.op !== '>' && c.op !== '>=') return null;
  return { col: c.left, op: c.op, val: c.right.value as number };
}

function areOverlappingRangeTautology(a: CmpExprAst, b: CmpExprAst): boolean {
  const ca = canonicalizeCmp(a);
  const cb = canonicalizeCmp(b);
  // x != c1 OR x != c2 with distinct literals c1 !== c2 (true for every non-NULL x)
  const isNeq = (op: CmpOp) => op === '!=' || op === '<>';
  if (
    isNeq(ca.op) &&
    isNeq(cb.op) &&
    sameOperand(ca.left, cb.left) &&
    ca.right.kind === 'literal' &&
    cb.right.kind === 'literal' &&
    ca.right.valueType !== 'null' &&
    cb.right.valueType !== 'null' &&
    !sameOperand(ca.right, cb.right)
  ) {
    return true;
  }
  // x <= c OR x != c  /  x >= c OR x != c  (covers c via <=/>= and everything else via !=)
  const coversClosedAndNeq = (one: CmpExprAst, other: CmpExprAst): boolean =>
    (one.op === '<=' || one.op === '>=') &&
    isNeq(other.op) &&
    sameOperand(one.left, other.left) &&
    sameOperand(one.right, other.right);
  if (coversClosedAndNeq(ca, cb) || coversClosedAndNeq(cb, ca)) {
    return true;
  }

  const ra = asNumericRange(a);
  const rb = asNumericRange(b);
  if (!ra || !rb || !sameOperand(ra.col, rb.col)) return false;
  const isUpper = (op: string) => op === '<' || op === '<=';
  const isLower = (op: string) => op === '>' || op === '>=';
  const pair = (upper: typeof ra, lower: typeof rb): boolean => {
    if (upper.val > lower.val) return true;
    if (upper.val === lower.val && (upper.op === '<=' || lower.op === '>=')) return true;
    return false;
  };
  if (isUpper(ra.op) && isLower(rb.op)) return pair(ra, rb);
  if (isLower(ra.op) && isUpper(rb.op)) return pair(rb, ra);
  return false;
}

function sameInItems(a: (LiteralValueAst | ParamValueAst)[], b: (LiteralValueAst | ParamValueAst)[]): boolean {
  if (a.length !== b.length) return false;
  const norm = (items: (LiteralValueAst | ParamValueAst)[]) =>
    items
      .map((it) => (it.kind === 'param' ? `p:${it.raw.toLowerCase()}` : `l:${it.valueType}:${String(it.value)}`))
      .sort();
  const na = norm(a);
  const nb = norm(b);
  return na.every((v, i) => v === nb[i]);
}

function areComplementaryDisjuncts(a: ExprAst, b: ExprAst): boolean {
  const ua = unwrapParen(a);
  const ub = unwrapParen(b);
  // x IS NULL OR x IS NOT NULL (true for 100% of rows including NULLs in 3-valued logic)
  if (ua.kind === 'is' && ub.kind === 'is' && ua.target === 'NULL' && ub.target === 'NULL') {
    if (ua.negated !== ub.negated && sameOperand(ua.left, ub.left)) return true;
  }
  // x IN (...) OR x NOT IN (...)
  if (ua.kind === 'in' && ub.kind === 'in' && ua.negated !== ub.negated) {
    if (sameOperand(ua.left, ub.left) && sameInItems(ua.items, ub.items)) return true;
  }
  // x BETWEEN a AND b OR x NOT BETWEEN a AND b
  if (ua.kind === 'between' && ub.kind === 'between' && ua.negated !== ub.negated) {
    if (sameOperand(ua.left, ub.left) && sameOperand(ua.low, ub.low) && sameOperand(ua.high, ub.high)) return true;
  }
  // Complementary comparison pairs (e.g. id = 1 OR id != 1, id < 5 OR id >= 5, id <= 5 OR id >= 5, id > 1 OR id < 2, LIKE/NOT LIKE)
  if (ua.kind === 'cmp' && ub.kind === 'cmp') {
    const na = canonicalizeCmp(ua);
    const nb = canonicalizeCmp(ub);
    if (sameOperand(na.left, nb.left) && sameOperand(na.right, nb.right) && isComplementaryCmpOp(na.op, nb.op)) {
      return true;
    }
    const flippedB = flipCmpOp(nb.op);
    if (
      flippedB !== null &&
      sameOperand(na.left, nb.right) &&
      sameOperand(na.right, nb.left) &&
      isComplementaryCmpOp(na.op, flippedB)
    ) {
      return true;
    }
    if (areOverlappingRangeTautology(ua, ub)) {
      return true;
    }
  }
  // NOT expr OR expr
  if (ua.kind === 'not' && serializeExpr(unwrapParen(ua.expr)).toLowerCase() === serializeExpr(ub).toLowerCase()) {
    return true;
  }
  if (ub.kind === 'not' && serializeExpr(unwrapParen(ub.expr)).toLowerCase() === serializeExpr(ua).toLowerCase()) {
    return true;
  }
  return false;
}

function isPureWildcardLikePattern(o: OperandAst): boolean {
  return o.kind === 'literal' && o.valueType === 'string' && /^%+$/.test(String(o.value));
}

export function evalExprTruth(expr: ExprAst): boolean | 'unknown' {
  switch (expr.kind) {
    case 'bool':
      return expr.value;
    case 'paren':
      return evalExprTruth(expr.expr);
    case 'not': {
      const inner = evalExprTruth(expr.expr);
      return inner === 'unknown' ? 'unknown' : !inner;
    }
    case 'and': {
      const l = evalExprTruth(expr.left);
      const r = evalExprTruth(expr.right);
      if (l === false || r === false) return false;
      if (l === true && r === true) return true;
      return 'unknown';
    }
    case 'or': {
      const l = evalExprTruth(expr.left);
      const r = evalExprTruth(expr.right);
      if (l === true || r === true) return true;
      const disjuncts = flattenOrDisjuncts(expr);
      for (let i = 0; i < disjuncts.length; i++) {
        for (let j = i + 1; j < disjuncts.length; j++) {
          if (areComplementaryDisjuncts(disjuncts[i], disjuncts[j])) return true;
        }
      }
      if (l === false && r === false) return false;
      return 'unknown';
    }
    case 'cmp': {
      if (sameOperand(expr.left, expr.right)) {
        if (expr.op === '=' || expr.op === '<=' || expr.op === '>=') return true;
        if (expr.op === '!=' || expr.op === '<>' || expr.op === '<' || expr.op === '>') return false;
      }
      if ((expr.op === 'LIKE' || expr.op === 'ILIKE') && isPureWildcardLikePattern(expr.right)) {
        return true;
      }
      if ((expr.op === 'NOT LIKE' || expr.op === 'NOT ILIKE') && isPureWildcardLikePattern(expr.right)) {
        return false;
      }
      if (expr.left.kind === 'literal' && expr.right.kind === 'literal') {
        return evalConstantComparison(expr.op, expr.left, expr.right);
      }
      return 'unknown';
    }
    case 'is': {
      if (expr.left.kind === 'literal') {
        let match = false;
        if (expr.target === 'NULL') match = expr.left.valueType === 'null';
        if (expr.target === 'TRUE') match = expr.left.value === true;
        if (expr.target === 'FALSE') match = expr.left.value === false;
        return expr.negated ? !match : match;
      }
      return 'unknown';
    }
    case 'in': {
      if (expr.left.kind === 'literal') {
        const leftLit = expr.left;
        if (leftLit.valueType === 'null') return 'unknown';
        const has = expr.items.some(
          (it) => it.kind === 'literal' && it.valueType === leftLit.valueType && it.value === leftLit.value,
        );
        return expr.negated ? !has : has;
      }
      return 'unknown';
    }
    case 'between': {
      if (sameOperand(expr.left, expr.low) && sameOperand(expr.left, expr.high)) {
        return expr.negated ? false : true;
      }
      if (expr.low.kind === 'literal' && expr.high.kind === 'literal') {
        if (evalConstantComparison('>', expr.low, expr.high)) {
          return expr.negated ? true : false;
        }
      }
      if (expr.left.kind === 'literal' && expr.low.kind === 'literal' && expr.high.kind === 'literal') {
        const within =
          evalConstantComparison('>=', expr.left, expr.low) &&
          evalConstantComparison('<=', expr.left, expr.high);
        return expr.negated ? !within : within;
      }
      return 'unknown';
    }
  }
}

function isPureConstantLeaf(expr: ExprAst): boolean {
  switch (expr.kind) {
    case 'bool':
      return true;
    case 'cmp':
      return expr.left.kind === 'literal' && expr.right.kind === 'literal';
    case 'is':
      return expr.left.kind === 'literal';
    case 'in':
      return expr.left.kind === 'literal' && expr.items.every((it) => it.kind === 'literal');
    case 'between':
      return expr.left.kind === 'literal' && expr.low.kind === 'literal' && expr.high.kind === 'literal';
    default:
      return false;
  }
}

function containsTautologyOrConstantNode(expr: ExprAst): boolean {
  if (evalExprTruth(expr) === true || isPureConstantLeaf(expr)) return true;
  switch (expr.kind) {
    case 'and':
    case 'or':
      return containsTautologyOrConstantNode(expr.left) || containsTautologyOrConstantNode(expr.right);
    case 'not':
    case 'paren':
      return containsTautologyOrConstantNode(expr.expr);
    default:
      return false;
  }
}

export function assertNoTautology(expr: ExprAst): void {
  if (containsTautologyOrConstantNode(expr)) {
    throw Errors.transform('refusing: tautology or constant-only predicate in WHERE (fail-closed, I2)');
  }
}

export function collectExprColumns(expr: ExprAst, out = new Set<string>()): Set<string> {
  const addOp = (o: OperandAst) => {
    if (o.kind === 'column') out.add(o.column);
  };
  switch (expr.kind) {
    case 'and':
    case 'or':
      collectExprColumns(expr.left, out);
      collectExprColumns(expr.right, out);
      break;
    case 'not':
    case 'paren':
      collectExprColumns(expr.expr, out);
      break;
    case 'cmp':
      addOp(expr.left);
      addOp(expr.right);
      break;
    case 'is':
    case 'in':
      addOp(expr.left);
      break;
    case 'between':
      addOp(expr.left);
      addOp(expr.low);
      addOp(expr.high);
      break;
    case 'bool':
      break;
  }
  return out;
}

export function parseSelectAst(sql: string): SelectAst {
  const tokens = tokenizeSql(sql);
  const parser = new SelectParser(tokens);
  return parser.parseStatement();
}

export function parseWhereFragmentHasTautology(whereClause: string): boolean {
  if (!whereClause || !whereClause.trim()) return false;
  try {
    const tokens = tokenizeSql(whereClause);
    const parser = new SelectParser(tokens, true);
    const expr = parser.parseOrExpr();
    return containsTautologyOrConstantNode(expr);
  } catch {
    return true;
  }
}

export function escapeSqlString(val: string): string {
  return `'${val.replace(/'/g, "''")}'`;
}

function formatIdent(name: string, quoted?: boolean): string {
  if (quoted || RESERVED_WORDS.has(name.toUpperCase())) {
    return `"${name.replace(/"/g, '""')}"`;
  }
  return name;
}

function serializeOperand(o: OperandAst): string {
  switch (o.kind) {
    case 'column':
      return o.table ? `${o.table}.${formatIdent(o.column, o.quoted)}` : formatIdent(o.column, o.quoted);
    case 'param':
      return o.raw;
    case 'literal':
      if (o.valueType === 'null') return 'NULL';
      if (o.valueType === 'boolean') return o.value ? 'TRUE' : 'FALSE';
      if (o.valueType === 'number') return String(o.value);
      return escapeSqlString(String(o.value));
  }
}

export function serializeExpr(expr: ExprAst): string {
  switch (expr.kind) {
    case 'bool':
      return expr.value ? 'TRUE' : 'FALSE';
    case 'paren':
      return `(${serializeExpr(expr.expr)})`;
    case 'not':
      return `NOT ${serializeExpr(expr.expr)}`;
    case 'and':
      return `${serializeExpr(expr.left)} AND ${serializeExpr(expr.right)}`;
    case 'or':
      return `${serializeExpr(expr.left)} OR ${serializeExpr(expr.right)}`;
    case 'cmp':
      return `${serializeOperand(expr.left)} ${expr.op} ${serializeOperand(expr.right)}`;
    case 'is':
      return `${serializeOperand(expr.left)} IS ${expr.negated ? 'NOT ' : ''}${expr.target}`;
    case 'in':
      return `${serializeOperand(expr.left)} ${expr.negated ? 'NOT ' : ''}IN (${expr.items.map(serializeOperand).join(', ')})`;
    case 'between':
      return `${serializeOperand(expr.left)} ${expr.negated ? 'NOT ' : ''}BETWEEN ${serializeOperand(expr.low)} AND ${serializeOperand(expr.high)}`;
  }
}

export function serializeSelectAst(ast: SelectAst): string {
  const distinctPart = ast.distinct ? 'DISTINCT ' : '';
  const projPart =
    ast.columns === '*'
      ? '*'
      : ast.columns
          .map((c) => {
            const col = formatIdent(c.column, c.quoted);
            const base = c.table ? `${formatIdent(c.table, c.tableQuoted)}.${col}` : col;
            return c.alias ? `${base} AS ${formatIdent(c.alias, c.aliasQuoted)}` : base;
          })
          .join(', ');
  const tbl = formatIdent(ast.from.table, ast.from.tableQuoted);
  const fromBase = ast.from.schema ? `${formatIdent(ast.from.schema, ast.from.schemaQuoted)}.${tbl}` : tbl;
  const fromPart = ast.from.alias ? `${fromBase} AS ${formatIdent(ast.from.alias, ast.from.aliasQuoted)}` : fromBase;
  const wherePart = ast.where ? ` WHERE ${serializeExpr(ast.where)}` : '';
  const orderPart =
    ast.orderBy.length > 0
      ? ` ORDER BY ${ast.orderBy.map((o) => `${o.table ? `${formatIdent(o.table, o.tableQuoted)}.` : ''}${formatIdent(o.column, o.quoted)} ${o.direction}`).join(', ')}`
      : '';
  const limitPart = ast.limit !== undefined ? ` LIMIT ${ast.limit}` : '';
  const offsetPart = ast.offset !== undefined ? ` OFFSET ${ast.offset}` : '';

  return `SELECT ${distinctPart}${projPart} FROM ${fromPart}${wherePart}${orderPart}${limitPart}${offsetPart}`;
}
