"""Zero-dependency SQL lexer, recursive-descent SELECT AST parser,
three-valued tautology/constant prover, and canonical serializer.
Parity mirror of core/sql-ast.ts (simple-select-v2).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

SYSTEM_SCHEMAS = {
    "pg_catalog",
    "information_schema",
    "pg_toast",
    "mysql",
    "performance_schema",
    "sys",
}

SYSTEM_TABLES = {
    "sqlite_master",
    "sqlite_schema",
    "sqlite_temp_master",
    "pg_shadow",
    "pg_authid",
    "pg_roles",
    "pg_stat_activity",
    "pg_settings",
}

SYSTEM_COLUMNS = {
    "xmin",
    "xmax",
    "cmin",
    "cmax",
    "ctid",
    "tableoid",
    "oid",
    "_rowid_",
    "rowid",
}

FORBIDDEN_KEYWORDS = {
    "UNION": "UNION",
    "INTERSECT": "INTERSECT",
    "EXCEPT": "EXCEPT",
    "JOIN": "JOIN",
    "INNER": "JOIN",
    "LEFT": "JOIN",
    "RIGHT": "JOIN",
    "FULL": "JOIN",
    "CROSS": "JOIN",
    "NATURAL": "JOIN",
    "INTO": "INTO",
    "GROUP": "GROUP BY",
    "HAVING": "HAVING",
    "WINDOW": "WINDOW",
    "FOR": "FOR UPDATE/SHARE",
    "FETCH": "FETCH",
    "LATERAL": "LATERAL",
    "VALUES": "VALUES",
    "RETURNING": "RETURNING",
    "COPY": "COPY",
    "EXEC": "EXEC",
    "EXECUTE": "EXEC",
}

RESERVED_WORDS = {
    "SELECT", "DISTINCT", "FROM", "WHERE", "AND", "OR", "NOT", "IN", "BETWEEN",
    "IS", "NULL", "TRUE", "FALSE", "LIKE", "ILIKE", "ORDER", "BY", "ASC", "DESC",
    "LIMIT", "OFFSET", "AS", "ON", "USING", "CASE", "WHEN", "THEN", "ELSE", "END",
    "EXISTS", "ALL", "ANY", "SOME", "CAST", "OVER", "WITH",
    *FORBIDDEN_KEYWORDS.keys(),
}

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    upper: str
    pos: int


def tokenize_sql(sql: str) -> list[Token]:
    if not isinstance(sql, str):
        raise ValueError("refusing: SQL must be a string")
    if len(sql.encode("utf-8")) > 8192:
        raise ValueError("refusing: SQL exceeds 8KB bound")

    tokens: list[Token] = []
    i = 0
    n = len(sql)

    while i < n:
        ch = sql[i]
        if ch in " \t\r\n":
            i += 1
            continue

        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            raise ValueError("refusing: forbidden construct inline comment --")
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            raise ValueError("refusing: forbidden construct block comment /* */")

        if ch == "'":
            start = i
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                if sql[i] == "\\":
                    raise ValueError("refusing: backslash escape in string literal")
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(sql[i])
                i += 1
            if not closed:
                raise ValueError("refusing: unterminated string literal")
            val = "".join(buf)
            tokens.append(Token("string", val, val.upper(), start))
            continue

        if ch == '"':
            start = i
            i += 1
            buf = []
            closed = False
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(sql[i])
                i += 1
            val = "".join(buf)
            if not closed or not val:
                raise ValueError("refusing: invalid double-quoted identifier")
            tokens.append(Token("quoted_ident", val, val.upper(), start))
            continue

        if ch == "$":
            m = re.match(r"^\$([1-9]\d{0,3})\b", sql[i:])
            if not m:
                raise ValueError("refusing: dollar-quoted string or invalid parameter")
            tokens.append(Token("param", m.group(0), m.group(0), i))
            i += len(m.group(0))
            continue

        if ch == "?":
            tokens.append(Token("param", "?", "?", i))
            i += 1
            continue

        if ch == ":":
            if i + 1 < n and sql[i + 1] == ":":
                raise ValueError("refusing: PostgreSQL type-cast operator :: denied")
            m = re.match(r"^:[A-Za-z_][A-Za-z0-9_]{0,63}", sql[i:])
            if not m:
                raise ValueError("refusing: invalid named parameter")
            tokens.append(Token("param", m.group(0), m.group(0).upper(), i))
            i += len(m.group(0))
            continue

        if ch.isdigit() or (
            ch == "-"
            and i + 1 < n
            and sql[i + 1].isdigit()
            and (not tokens or tokens[-1].kind in ("op", "lparen", "comma", "ident"))
        ):
            start = i
            if ch == "-":
                i += 1
            while i < n and sql[i].isdigit():
                i += 1
            if i + 1 < n and sql[i] == "." and sql[i + 1].isdigit():
                i += 1
                while i < n and sql[i].isdigit():
                    i += 1
            if i < n and (sql[i].isalpha() or sql[i] == "_"):
                raise ValueError(f"refusing: malformed numeric token at {start}")
            raw = sql[start:i]
            tokens.append(Token("number", raw, raw, start))
            continue

        if ch == "!" and i + 1 < n and sql[i + 1] == "=":
            tokens.append(Token("op", "!=", "!=", i))
            i += 2
            continue
        if ch == "<" and i + 1 < n and sql[i + 1] == ">":
            tokens.append(Token("op", "<>", "<>", i))
            i += 2
            continue
        if ch in ("<", ">") and i + 1 < n and sql[i + 1] == "=":
            v = sql[i : i + 2]
            tokens.append(Token("op", v, v, i))
            i += 2
            continue
        if ch in ("=", "<", ">"):
            tokens.append(Token("op", ch, ch, i))
            i += 1
            continue

        punct = {
            "*": "star",
            ",": "comma",
            ".": "dot",
            "(": "lparen",
            ")": "rparen",
            ";": "semicolon",
        }
        if ch in punct:
            tokens.append(Token(punct[ch], ch, ch, i))
            i += 1
            continue

        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            raw = sql[start:i]
            tokens.append(Token("ident", raw, raw.upper(), start))
            continue

        raise ValueError(f"refusing: unsupported SQL character '{ch}' at {i}")

    return tokens


def escape_sql_string(val: str) -> str:
    return "'" + val.replace("'", "''") + "'"


class _Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.idx = 0

    def peek(self, offset: int = 0) -> Token | None:
        pos = self.idx + offset
        return self.tokens[pos] if pos < len(self.tokens) else None

    def consume(self) -> Token:
        if self.idx >= len(self.tokens):
            raise ValueError("refusing: unexpected end of SQL statement")
        t = self.tokens[self.idx]
        self.idx += 1
        return t

    def is_kw(self, kw: str, offset: int = 0) -> bool:
        t = self.peek(offset)
        return t is not None and t.kind == "ident" and t.upper == kw

    def expect_kw(self, kw: str) -> None:
        t = self.peek()
        if t is None or t.kind != "ident" or t.upper != kw:
            self._check_forbidden(t)
            raise ValueError(f"refusing: expected {kw}, got '{t.value if t else 'EOF'}'")
        self.idx += 1

    def _check_forbidden(self, t: Token | None, allow_semi: bool = False) -> None:
        if t is None:
            return
        if t.kind == "semicolon":
            if not allow_semi:
                raise ValueError("refusing: multiple SQL statements denied")
            return
        if t.kind == "ident":
            if t.upper in FORBIDDEN_KEYWORDS:
                raise ValueError(f"refusing: forbidden construct {FORBIDDEN_KEYWORDS[t.upper]}")
            if t.upper == "WITH":
                raise ValueError("refusing: forbidden construct CTE WITH")
            if t.upper in ("INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "TRUNCATE", "CREATE", "GRANT"):
                raise ValueError(f"refusing: non-SELECT statement {t.upper} denied")

    def _parse_ident_meta(self, context: str) -> tuple[str, bool]:
        t = self.peek()
        if t is None:
            raise ValueError(f"refusing: expected {context} identifier")
        self._check_forbidden(t)
        if t.kind == "ident":
            if t.upper in RESERVED_WORDS:
                raise ValueError(f"refusing: unexpected keyword '{t.value}'")
            self.idx += 1
            if not IDENT_RE.match(t.value):
                raise ValueError(f"refusing: invalid {context} identifier '{t.value}'")
            return (t.value, False)
        if t.kind == "quoted_ident":
            self.idx += 1
            if not IDENT_RE.match(t.value):
                raise ValueError(f"refusing: invalid {context} identifier '{t.value}'")
            return (t.value, True)
        raise ValueError(f"refusing: invalid {context} token '{t.value}'")

    def _parse_ident(self, context: str) -> str:
        return self._parse_ident_meta(context)[0]

    def parse_statement(self) -> dict:
        if not self.tokens:
            raise ValueError("refusing: empty SQL statement")
        self._check_forbidden(self.peek())
        self.expect_kw("SELECT")

        distinct = False
        if self.is_kw("DISTINCT"):
            self.consume()
            if self.is_kw("ON"):
                raise ValueError("refusing: DISTINCT ON is not supported")
            distinct = True

        self.wildcard_table: str | None = None
        columns = self._parse_projection()
        self.expect_kw("FROM")
        from_ref = self._parse_from()

        if self.peek() and self.peek().kind == "comma":  # type: ignore[union-attr]
            raise ValueError("refusing: forbidden construct JOIN")
        self._check_forbidden(self.peek(), allow_semi=True)

        where = None
        if self.is_kw("WHERE"):
            self.consume()
            where = self._parse_or()

        self._check_forbidden(self.peek(), allow_semi=True)

        order_by: list[dict] = []
        if self.is_kw("ORDER"):
            self.consume()
            self.expect_kw("BY")
            order_by = self._parse_order_by()

        self._check_forbidden(self.peek(), allow_semi=True)

        limit = None
        if self.is_kw("LIMIT"):
            self.consume()
            limit = self._parse_non_neg_int("LIMIT")

        offset = None
        if self.is_kw("OFFSET"):
            self.consume()
            offset = self._parse_non_neg_int("OFFSET")

        if self.peek() and self.peek().kind == "semicolon":  # type: ignore[union-attr]
            self.consume()

        if self.peek() is not None:
            self._check_forbidden(self.peek())
            raise ValueError(f"refusing: unexpected trailing SQL token '{self.peek().value}'")  # type: ignore[union-attr]

        valid_quals = {from_ref["table"].lower()}
        if from_ref.get("alias"):
            valid_quals.add(from_ref["alias"].lower())

        if self.wildcard_table and self.wildcard_table.lower() not in valid_quals:
            raise ValueError(f"refusing: unknown table qualifier '{self.wildcard_table}' in SELECT *")
        if columns != "*":
            for c in columns:
                if c.get("table") and c["table"].lower() not in valid_quals:
                    raise ValueError(f"refusing: unknown table qualifier '{c['table']}'")
        if where is not None:
            _validate_expr_qualifiers(where, valid_quals)
            _assert_no_tautology(where)
        for o in order_by:
            if o.get("table") and o["table"].lower() not in valid_quals:
                raise ValueError(f"refusing: unknown table qualifier '{o['table']}' in ORDER BY")

        return {
            "distinct": distinct,
            "columns": columns,
            "from": from_ref,
            "where": where,
            "order_by": order_by,
            "limit": limit,
            "offset": offset,
        }

    def _parse_non_neg_int(self, clause: str) -> int:
        t = self.peek()
        if t is None or t.kind != "number" or not t.value.isdigit():
            raise ValueError(f"refusing: {clause} requires a non-negative integer")
        self.consume()
        return int(t.value)

    def _parse_projection(self) -> str | list[dict]:
        if self.peek() and self.peek().kind == "star":  # type: ignore[union-attr]
            self.consume()
            if self.peek() and self.peek().kind == "comma":  # type: ignore[union-attr]
                raise ValueError("refusing: mixing * with expressions denied")
            return "*"

        items: list[dict] = []
        while True:
            if self.peek() and self.peek().kind == "lparen" and self.is_kw("SELECT", 1):  # type: ignore[union-attr]
                raise ValueError("refusing: sub-SELECT denied")
            first, first_quoted = self._parse_ident_meta("column")
            if self.peek() and self.peek().kind == "lparen":  # type: ignore[union-attr]
                raise ValueError(f"refusing: SQL function {first}() denied")
            table = None
            table_quoted = False
            col = first
            col_quoted = first_quoted
            if self.peek() and self.peek().kind == "dot":  # type: ignore[union-attr]
                self.consume()
                if self.peek() and self.peek().kind == "star":  # type: ignore[union-attr]
                    self.consume()
                    if items or (self.peek() and self.peek().kind == "comma"):  # type: ignore[union-attr]
                        raise ValueError("refusing: qualified wildcard cannot be combined")
                    self.wildcard_table = first
                    return "*"
                table = first
                table_quoted = first_quoted
                col, col_quoted = self._parse_ident_meta("column")
            if col.lower() in SYSTEM_COLUMNS:
                raise ValueError(f"refusing: system column '{col}' denied")
            alias = None
            alias_quoted = False
            if self.is_kw("AS"):
                self.consume()
                alias, alias_quoted = self._parse_ident_meta("column alias")
            items.append({
                "table": table,
                "table_quoted": table_quoted,
                "column": col,
                "quoted": col_quoted,
                "alias": alias,
                "alias_quoted": alias_quoted,
            })
            if self.peek() and self.peek().kind == "comma":  # type: ignore[union-attr]
                self.consume()
                continue
            break
        return items

    def _parse_from(self) -> dict:
        if self.peek() and self.peek().kind == "lparen":  # type: ignore[union-attr]
            raise ValueError("refusing: sub-SELECT or derived table in FROM denied")
        first, first_quoted = self._parse_ident_meta("table")
        if self.peek() and self.peek().kind == "lparen":  # type: ignore[union-attr]
            raise ValueError(f"refusing: table function {first}() denied")
        schema = None
        schema_quoted = False
        table = first
        table_quoted = first_quoted
        if self.peek() and self.peek().kind == "dot":  # type: ignore[union-attr]
            self.consume()
            schema = first
            schema_quoted = first_quoted
            table, table_quoted = self._parse_ident_meta("table")
            if self.peek() and self.peek().kind == "dot":  # type: ignore[union-attr]
                raise ValueError("refusing: 3-part table reference denied")
        if schema and schema.lower() in SYSTEM_SCHEMAS:
            raise ValueError(f"refusing: system catalog schema '{schema}' denied")
        if table.lower() in SYSTEM_TABLES:
            raise ValueError(f"refusing: system catalog table '{table}' denied")
        alias = None
        alias_quoted = False
        if self.is_kw("AS"):
            self.consume()
            alias, alias_quoted = self._parse_ident_meta("table alias")
        else:
            nxt = self.peek()
            if nxt and nxt.kind == "ident" and nxt.upper not in RESERVED_WORDS:
                alias, alias_quoted = self._parse_ident_meta("table alias")
        return {
            "schema": schema,
            "schema_quoted": schema_quoted,
            "table": table,
            "table_quoted": table_quoted,
            "alias": alias,
            "alias_quoted": alias_quoted,
        }

    def _parse_order_by(self) -> list[dict]:
        out: list[dict] = []
        while True:
            first = self._parse_ident("ORDER BY column")
            if self.peek() and self.peek().kind == "lparen":  # type: ignore[union-attr]
                raise ValueError(f"refusing: SQL function {first}() denied in ORDER BY")
            table = None
            col = first
            if self.peek() and self.peek().kind == "dot":  # type: ignore[union-attr]
                self.consume()
                table = first
                col = self._parse_ident("ORDER BY column")
            if col.lower() in SYSTEM_COLUMNS:
                raise ValueError(f"refusing: system column '{col}' denied")
            direction = "ASC"
            if self.is_kw("ASC"):
                self.consume()
            elif self.is_kw("DESC"):
                self.consume()
                direction = "DESC"
            out.append({"table": table, "column": col, "direction": direction})
            if self.peek() and self.peek().kind == "comma":  # type: ignore[union-attr]
                self.consume()
                continue
            break
        return out

    def _parse_or(self) -> dict:
        left = self._parse_and()
        while self.is_kw("OR"):
            self.consume()
            right = self._parse_and()
            left = {"kind": "or", "left": left, "right": right}
        return left

    def _parse_and(self) -> dict:
        left = self._parse_not()
        while self.is_kw("AND"):
            self.consume()
            right = self._parse_not()
            left = {"kind": "and", "left": left, "right": right}
        return left

    def _parse_not(self) -> dict:
        if self.is_kw("NOT"):
            self.consume()
            return {"kind": "not", "expr": self._parse_not()}
        return self._parse_predicate()

    def _parse_predicate(self) -> dict:
        t = self.peek()
        if t is None:
            raise ValueError("refusing: unexpected end of WHERE clause")
        self._check_forbidden(t)
        if self.is_kw("EXISTS"):
            raise ValueError("refusing: sub-SELECT EXISTS denied")
        if t.kind == "lparen":
            if self.is_kw("SELECT", 1) or self.is_kw("WITH", 1):
                raise ValueError("refusing: sub-SELECT denied")
            self.consume()
            inner = self._parse_or()
            if not self.peek() or self.peek().kind != "rparen":  # type: ignore[union-attr]
                self._check_forbidden(self.peek())
                raise ValueError("refusing: unclosed parenthesis in WHERE")
            self.consume()
            return {"kind": "paren", "expr": inner}

        left = self._parse_operand()
        nxt = self.peek()
        if (
            nxt is None
            or nxt.kind in ("rparen", "semicolon")
            or self.is_kw("AND")
            or self.is_kw("OR")
            or self.is_kw("ORDER")
            or self.is_kw("LIMIT")
            or self.is_kw("OFFSET")
        ):
            if left["kind"] == "literal" and left["value_type"] == "boolean":
                return {"kind": "bool", "value": left["value"]}
            raise ValueError("refusing: bare non-comparison expression in WHERE")

        self._check_forbidden(nxt)

        if self.is_kw("IS"):
            self.consume()
            negated = False
            if self.is_kw("NOT"):
                self.consume()
                negated = True
            for target in ("NULL", "TRUE", "FALSE"):
                if self.is_kw(target):
                    self.consume()
                    return {"kind": "is", "negated": negated, "left": left, "target": target}
            raise ValueError("refusing: IS requires [NOT] NULL|TRUE|FALSE")

        negated_op = False
        if self.is_kw("NOT"):
            self.consume()
            negated_op = True

        if self.is_kw("IN"):
            self.consume()
            if not self.peek() or self.peek().kind != "lparen":  # type: ignore[union-attr]
                raise ValueError("refusing: IN requires parenthesized list")
            self.consume()
            if self.is_kw("SELECT") or self.is_kw("WITH"):
                raise ValueError("refusing: sub-SELECT in IN denied")
            items = []
            while True:
                item = self._parse_operand()
                if item["kind"] == "column":
                    raise ValueError("refusing: IN list items must be literals or params")
                items.append(item)
                if self.peek() and self.peek().kind == "comma":  # type: ignore[union-attr]
                    self.consume()
                    continue
                break
            if not self.peek() or self.peek().kind != "rparen":  # type: ignore[union-attr]
                raise ValueError("refusing: unclosed IN list")
            self.consume()
            return {"kind": "in", "negated": negated_op, "left": left, "items": items}

        if self.is_kw("BETWEEN"):
            self.consume()
            low = self._parse_operand()
            self.expect_kw("AND")
            high = self._parse_operand()
            return {"kind": "between", "negated": negated_op, "left": left, "low": low, "high": high}

        if self.is_kw("LIKE") or self.is_kw("ILIKE"):
            kw = self.consume().upper
            right = self._parse_operand()
            op = f"NOT {kw}" if negated_op else kw
            return {"kind": "cmp", "op": op, "left": left, "right": right}

        if negated_op:
            raise ValueError("refusing: unexpected NOT modifier in WHERE")

        if nxt.kind == "op":
            op = self.consume().value
            if self.peek() and self.peek().kind == "lparen" and self.is_kw("SELECT", 1):  # type: ignore[union-attr]
                raise ValueError("refusing: sub-SELECT denied")
            right = self._parse_operand()
            return {"kind": "cmp", "op": op, "left": left, "right": right}

        raise ValueError(f"refusing: unsupported operator '{nxt.value}' in WHERE")

    def _parse_operand(self) -> dict:
        t = self.peek()
        if t is None:
            raise ValueError("refusing: expected operand in WHERE")
        self._check_forbidden(t)
        if t.kind == "string":
            self.consume()
            return {"kind": "literal", "value_type": "string", "value": t.value}
        if t.kind == "number":
            self.consume()
            val: int | float = float(t.value) if "." in t.value else int(t.value)
            return {"kind": "literal", "value_type": "number", "value": val}
        if t.kind == "param":
            self.consume()
            return {"kind": "param", "raw": t.value}
        if t.kind == "ident":
            if t.upper in ("TRUE", "FALSE"):
                self.consume()
                return {"kind": "literal", "value_type": "boolean", "value": t.upper == "TRUE"}
            if t.upper == "NULL":
                self.consume()
                return {"kind": "literal", "value_type": "null", "value": None}
            if t.upper in ("CURRENT_USER", "SESSION_USER", "SYSTEM_USER", "CURRENT_ROLE"):
                raise ValueError(f"refusing: session info identifier {t.upper} denied")
            if t.upper in RESERVED_WORDS:
                raise ValueError(f"refusing: unexpected keyword '{t.value}'")
            first = self.consume().value
            if self.peek() and self.peek().kind == "lparen":  # type: ignore[union-attr]
                raise ValueError(f"refusing: SQL function {first}() denied")
            if self.peek() and self.peek().kind == "dot":  # type: ignore[union-attr]
                self.consume()
                col = self._parse_ident("column")
                if col.lower() in SYSTEM_COLUMNS:
                    raise ValueError(f"refusing: system column '{col}' denied")
                return {"kind": "column", "table": first, "column": col}
            if first.lower() in SYSTEM_COLUMNS:
                raise ValueError(f"refusing: system column '{first}' denied")
            return {"kind": "column", "table": None, "column": first}
        if t.kind == "quoted_ident":
            first = self.consume().value
            if self.peek() and self.peek().kind == "dot":  # type: ignore[union-attr]
                self.consume()
                col, col_quoted = self._parse_ident_meta("column")
                if col.lower() in SYSTEM_COLUMNS:
                    raise ValueError(f"refusing: system column '{col}' denied")
                return {"kind": "column", "table": first, "column": col, "quoted": col_quoted}
            if first.lower() in SYSTEM_COLUMNS:
                raise ValueError(f"refusing: system column '{first}' denied")
            return {"kind": "column", "table": None, "column": first, "quoted": True}
        raise ValueError(f"refusing: unsupported operand '{t.value}'")


def _validate_expr_qualifiers(expr: dict, valid: set[str]) -> None:
    k = expr["kind"]
    if k in ("and", "or"):
        _validate_expr_qualifiers(expr["left"], valid)
        _validate_expr_qualifiers(expr["right"], valid)
    elif k in ("not", "paren"):
        _validate_expr_qualifiers(expr["expr"], valid)
    elif k == "cmp":
        for o in (expr["left"], expr["right"]):
            if o["kind"] == "column" and o.get("table") and o["table"].lower() not in valid:
                raise ValueError(f"refusing: unknown table qualifier '{o['table']}'")
    elif k in ("is", "in"):
        o = expr["left"]
        if o["kind"] == "column" and o.get("table") and o["table"].lower() not in valid:
            raise ValueError(f"refusing: unknown table qualifier '{o['table']}'")
    elif k == "between":
        for o in (expr["left"], expr["low"], expr["high"]):
            if o["kind"] == "column" and o.get("table") and o["table"].lower() not in valid:
                raise ValueError(f"refusing: unknown table qualifier '{o['table']}'")


def _same_operand(a: dict, b: dict) -> bool:
    if a["kind"] == "column" and b["kind"] == "column":
        return a["column"].lower() == b["column"].lower()
    if a["kind"] == "param" and b["kind"] == "param" and a["raw"] != "?":
        return a["raw"].lower() == b["raw"].lower()
    return False


def _eval_const_cmp(op: str, left: dict, right: dict) -> bool:
    if left["value_type"] == "null" or right["value_type"] == "null":
        return False
    lv, rv = left["value"], right["value"]
    if not (isinstance(lv, (int, float)) and isinstance(rv, (int, float))):
        lv, rv = str(lv), str(rv)
    if op == "=":
        return lv == rv
    if op in ("!=", "<>"):
        return lv != rv
    if op == "<":
        return lv < rv  # type: ignore[operator]
    if op == "<=":
        return lv <= rv  # type: ignore[operator]
    if op == ">":
        return lv > rv  # type: ignore[operator]
    if op == ">=":
        return lv >= rv  # type: ignore[operator]
    return False


def _unwrap_paren(expr: dict) -> dict:
    cur = expr
    while cur["kind"] == "paren":
        cur = cur["expr"]
    return cur


def _flatten_or(expr: dict, out: list[dict] | None = None) -> list[dict]:
    if out is None:
        out = []
    u = _unwrap_paren(expr)
    if u["kind"] == "or":
        _flatten_or(u["left"], out)
        _flatten_or(u["right"], out)
    else:
        out.append(u)
    return out


_FLIP_CMP_OP = {
    "=": "=",
    "!=": "!=",
    "<>": "<>",
    "<": ">",
    ">": "<",
    "<=": ">=",
    ">=": "<=",
}

_COMPLEMENT_CMP_PAIRS = {
    ("=", "!="),
    ("!=", "="),
    ("=", "<>"),
    ("<>", "="),
    ("<", ">="),
    (">=", "<"),
    (">", "<="),
    ("<=", ">"),
    ("<=", ">="),
    (">=", "<="),
    ("LIKE", "NOT LIKE"),
    ("NOT LIKE", "LIKE"),
    ("ILIKE", "NOT ILIKE"),
    ("NOT ILIKE", "ILIKE"),
}


def _canonicalize_cmp(expr: dict) -> dict:
    op = expr["op"]
    if op in _FLIP_CMP_OP and expr["left"]["kind"] == "literal" and expr["right"]["kind"] != "literal":
        return {"kind": "cmp", "op": _FLIP_CMP_OP[op], "left": expr["right"], "right": expr["left"]}
    return expr


def _as_numeric_range(expr: dict) -> tuple[dict, str, float] | None:
    c = _canonicalize_cmp(expr)
    if c["right"]["kind"] != "literal" or c["right"]["value_type"] != "number":
        return None
    if c["op"] not in ("<", "<=", ">", ">="):
        return None
    return (c["left"], c["op"], float(c["right"]["value"]))


def _are_overlapping_range_tautology(a: dict, b: dict) -> bool:
    ca, cb = _canonicalize_cmp(a), _canonicalize_cmp(b)
    # x != c1 OR x != c2 with distinct non-null literals
    if (
        ca["op"] in ("!=", "<>")
        and cb["op"] in ("!=", "<>")
        and _same_operand(ca["left"], cb["left"])
        and ca["right"]["kind"] == "literal"
        and cb["right"]["kind"] == "literal"
        and ca["right"]["value_type"] != "null"
        and cb["right"]["value_type"] != "null"
        and not _same_cmp_operand(ca["right"], cb["right"])
    ):
        return True
    # x <= c OR x != c  /  x >= c OR x != c
    for one, other in ((ca, cb), (cb, ca)):
        if (
            one["op"] in ("<=", ">=")
            and other["op"] in ("!=", "<>")
            and _same_operand(one["left"], other["left"])
            and _same_cmp_operand(one["right"], other["right"])
        ):
            return True

    ra, rb = _as_numeric_range(a), _as_numeric_range(b)
    if ra is None or rb is None or not _same_operand(ra[0], rb[0]):
        return False

    def _pair(upper: tuple[dict, str, float], lower: tuple[dict, str, float]) -> bool:
        if upper[2] > lower[2]:
            return True
        return upper[2] == lower[2] and (upper[1] == "<=" or lower[1] == ">=")

    if ra[1] in ("<", "<=") and rb[1] in (">", ">="):
        return _pair(ra, rb)
    if ra[1] in (">", ">=") and rb[1] in ("<", "<="):
        return _pair(rb, ra)
    return False


def _same_in_items(a: list[dict], b: list[dict]) -> bool:
    if len(a) != len(b):
        return False

    def _norm(items: list[dict]) -> list[str]:
        return sorted(
            f"p:{it['raw'].lower()}" if it["kind"] == "param" else f"l:{it['value_type']}:{it['value']}"
            for it in items
        )

    return _norm(a) == _norm(b)


def _same_cmp_operand(a: dict, b: dict) -> bool:
    if _same_operand(a, b):
        return True
    if a["kind"] == "literal" and b["kind"] == "literal" and a["value_type"] == b["value_type"]:
        if a["value_type"] == "null":
            return False
        return bool(a["value"] == b["value"])
    return False


def _are_complementary(a: dict, b: dict) -> bool:
    ua, ub = _unwrap_paren(a), _unwrap_paren(b)
    if ua["kind"] == "is" and ub["kind"] == "is" and ua["target"] == "NULL" and ub["target"] == "NULL":
        if ua["negated"] != ub["negated"] and _same_operand(ua["left"], ub["left"]):
            return True
    if ua["kind"] == "in" and ub["kind"] == "in" and ua["negated"] != ub["negated"]:
        if _same_operand(ua["left"], ub["left"]) and _same_in_items(ua["items"], ub["items"]):
            return True
    if ua["kind"] == "between" and ub["kind"] == "between" and ua["negated"] != ub["negated"]:
        if (
            _same_operand(ua["left"], ub["left"])
            and _same_cmp_operand(ua["low"], ub["low"])
            and _same_cmp_operand(ua["high"], ub["high"])
        ):
            return True
    if ua["kind"] == "not" and serialize_expr(_unwrap_paren(ua["expr"])).lower() == serialize_expr(ub).lower():
        return True
    if ub["kind"] == "not" and serialize_expr(_unwrap_paren(ub["expr"])).lower() == serialize_expr(ua).lower():
        return True
    if ua["kind"] == "cmp" and ub["kind"] == "cmp":
        oa, ob = ua["op"], ub["op"]
        if _same_cmp_operand(ua["left"], ub["left"]) and _same_cmp_operand(ua["right"], ub["right"]):
            if (oa, ob) in _COMPLEMENT_CMP_PAIRS:
                return True
        if ob in _FLIP_CMP_OP and _same_cmp_operand(ua["left"], ub["right"]) and _same_cmp_operand(ua["right"], ub["left"]):
            if (oa, _FLIP_CMP_OP[ob]) in _COMPLEMENT_CMP_PAIRS:
                return True
        if _are_overlapping_range_tautology(ua, ub):
            return True
    return False


def _is_pure_wildcard_like(o: dict) -> bool:
    return o["kind"] == "literal" and o["value_type"] == "string" and bool(re.fullmatch(r"%+", str(o["value"])))


def eval_expr_truth(expr: dict) -> bool | str:
    k = expr["kind"]
    if k == "bool":
        return bool(expr["value"])
    if k == "paren":
        return eval_expr_truth(expr["expr"])
    if k == "not":
        inner = eval_expr_truth(expr["expr"])
        return "unknown" if inner == "unknown" else (not inner)
    if k == "and":
        l, r = eval_expr_truth(expr["left"]), eval_expr_truth(expr["right"])
        if l is False or r is False:
            return False
        if l is True and r is True:
            return True
        return "unknown"
    if k == "or":
        l, r = eval_expr_truth(expr["left"]), eval_expr_truth(expr["right"])
        if l is True or r is True:
            return True
        disjuncts = _flatten_or(expr)
        for i in range(len(disjuncts)):
            for j in range(i + 1, len(disjuncts)):
                if _are_complementary(disjuncts[i], disjuncts[j]):
                    return True
        if l is False and r is False:
            return False
        return "unknown"
    if k == "cmp":
        if _same_operand(expr["left"], expr["right"]):
            if expr["op"] in ("=", "<=", ">="):
                return True
            if expr["op"] in ("!=", "<>", "<", ">"):
                return False
        if expr["op"] in ("LIKE", "ILIKE") and _is_pure_wildcard_like(expr["right"]):
            return True
        if expr["op"] in ("NOT LIKE", "NOT ILIKE") and _is_pure_wildcard_like(expr["right"]):
            return False
        if expr["left"]["kind"] == "literal" and expr["right"]["kind"] == "literal":
            return _eval_const_cmp(expr["op"], expr["left"], expr["right"])
        return "unknown"
    if k == "is":
        if expr["left"]["kind"] == "literal":
            vt, val, tgt = expr["left"]["value_type"], expr["left"]["value"], expr["target"]
            match = (tgt == "NULL" and vt == "null") or (tgt == "TRUE" and val is True) or (tgt == "FALSE" and val is False)
            return (not match) if expr["negated"] else match
        return "unknown"
    if k == "in":
        if expr["left"]["kind"] == "literal":
            if expr["left"]["value_type"] == "null":
                return "unknown"
            ltype, lval = expr["left"]["value_type"], expr["left"]["value"]
            has = any(it["kind"] == "literal" and it["value_type"] == ltype and it["value"] == lval for it in expr["items"])
            return (not has) if expr["negated"] else has
        return "unknown"
    if k == "between":
        if _same_operand(expr["left"], expr["low"]) and _same_operand(expr["left"], expr["high"]):
            return False if expr["negated"] else True
        if expr["low"]["kind"] == "literal" and expr["high"]["kind"] == "literal":
            if _eval_const_cmp(">", expr["low"], expr["high"]):
                return True if expr["negated"] else False
        if expr["left"]["kind"] == "literal" and expr["low"]["kind"] == "literal" and expr["high"]["kind"] == "literal":
            within = _eval_const_cmp(">=", expr["left"], expr["low"]) and _eval_const_cmp("<=", expr["left"], expr["high"])
            return (not within) if expr["negated"] else within
        return "unknown"
    return "unknown"


def _is_pure_const_leaf(expr: dict) -> bool:
    k = expr["kind"]
    if k == "bool":
        return True
    if k == "cmp":
        return expr["left"]["kind"] == "literal" and expr["right"]["kind"] == "literal"
    if k == "is":
        return expr["left"]["kind"] == "literal"
    if k == "in":
        return expr["left"]["kind"] == "literal" and all(it["kind"] == "literal" for it in expr["items"])
    if k == "between":
        return expr["left"]["kind"] == "literal" and expr["low"]["kind"] == "literal" and expr["high"]["kind"] == "literal"
    return False


def _contains_tautology(expr: dict) -> bool:
    if eval_expr_truth(expr) is True or _is_pure_const_leaf(expr):
        return True
    k = expr["kind"]
    if k in ("and", "or"):
        return _contains_tautology(expr["left"]) or _contains_tautology(expr["right"])
    if k in ("not", "paren"):
        return _contains_tautology(expr["expr"])
    return False


def _assert_no_tautology(expr: dict) -> None:
    if _contains_tautology(expr):
        raise ValueError("refusing: tautology or constant-only predicate in WHERE")


def collect_expr_columns(expr: dict, out: set[str] | None = None) -> set[str]:
    if out is None:
        out = set()
    k = expr["kind"]
    if k in ("and", "or"):
        collect_expr_columns(expr["left"], out)
        collect_expr_columns(expr["right"], out)
    elif k in ("not", "paren"):
        collect_expr_columns(expr["expr"], out)
    elif k == "cmp":
        for o in (expr["left"], expr["right"]):
            if o["kind"] == "column":
                out.add(o["column"])
    elif k in ("is", "in"):
        if expr["left"]["kind"] == "column":
            out.add(expr["left"]["column"])
    elif k == "between":
        for o in (expr["left"], expr["low"], expr["high"]):
            if o["kind"] == "column":
                out.add(o["column"])
    return out


def _fmt_ident(name: str, quoted: bool = False) -> str:
    if quoted or name.upper() in RESERVED_WORDS:
        return '"' + name.replace('"', '""') + '"'
    return name


def _ser_op(o: dict) -> str:
    if o["kind"] == "column":
        col = _fmt_ident(o["column"], bool(o.get("quoted")))
        return f"{_fmt_ident(o['table'])}.{col}" if o.get("table") else col
    if o["kind"] == "param":
        return o["raw"]
    vt, v = o["value_type"], o["value"]
    if vt == "null":
        return "NULL"
    if vt == "boolean":
        return "TRUE" if v else "FALSE"
    if vt == "number":
        return str(v)
    return escape_sql_string(str(v))


def serialize_expr(expr: dict) -> str:
    k = expr["kind"]
    if k == "bool":
        return "TRUE" if expr["value"] else "FALSE"
    if k == "paren":
        return f"({serialize_expr(expr['expr'])})"
    if k == "not":
        return f"NOT {serialize_expr(expr['expr'])}"
    if k == "and":
        return f"{serialize_expr(expr['left'])} AND {serialize_expr(expr['right'])}"
    if k == "or":
        return f"{serialize_expr(expr['left'])} OR {serialize_expr(expr['right'])}"
    if k == "cmp":
        return f"{_ser_op(expr['left'])} {expr['op']} {_ser_op(expr['right'])}"
    if k == "is":
        return f"{_ser_op(expr['left'])} IS {'NOT ' if expr['negated'] else ''}{expr['target']}"
    if k == "in":
        items = ", ".join(_ser_op(it) for it in expr["items"])
        return f"{_ser_op(expr['left'])} {'NOT ' if expr['negated'] else ''}IN ({items})"
    if k == "between":
        return f"{_ser_op(expr['left'])} {'NOT ' if expr['negated'] else ''}BETWEEN {_ser_op(expr['low'])} AND {_ser_op(expr['high'])}"
    raise ValueError(f"unsupported expr kind: {k}")


def parse_select_ast(sql: str) -> dict:
    return _Parser(tokenize_sql(sql)).parse_statement()


def serialize_select_ast(ast: dict) -> str:
    dist = "DISTINCT " if ast["distinct"] else ""
    if ast["columns"] == "*":
        proj = "*"
    else:
        parts = []
        for c in ast["columns"]:
            col = _fmt_ident(c["column"], bool(c.get("quoted")))
            base = f"{_fmt_ident(c['table'], bool(c.get('table_quoted')))}.{col}" if c.get("table") else col
            parts.append(f"{base} AS {_fmt_ident(c['alias'], bool(c.get('alias_quoted')))}" if c.get("alias") else base)
        proj = ", ".join(parts)
    f = ast["from"]
    tbl = _fmt_ident(f["table"], bool(f.get("table_quoted")))
    f_base = f"{_fmt_ident(f['schema'], bool(f.get('schema_quoted')))}.{tbl}" if f.get("schema") else tbl
    f_part = f"{f_base} AS {_fmt_ident(f['alias'], bool(f.get('alias_quoted')))}" if f.get("alias") else f_base
    w_part = f" WHERE {serialize_expr(ast['where'])}" if ast.get("where") else ""
    o_part = (
        " ORDER BY " + ", ".join(f"{_fmt_ident(o['table']) + '.' if o.get('table') else ''}{_fmt_ident(o['column'])} {o['direction']}" for o in ast["order_by"])
        if ast["order_by"]
        else ""
    )
    l_part = f" LIMIT {ast['limit']}" if ast.get("limit") is not None else ""
    off_part = f" OFFSET {ast['offset']}" if ast.get("offset") is not None else ""
    return f"SELECT {dist}{proj} FROM {f_part}{w_part}{o_part}{l_part}{off_part}"


def narrow_select(
    sql: str,
    allowed_fields: list[str],
    max_rows: int,
    tenant_value: str | None = None,
    *,
    tenant_field: str = "tenant",
    allowed_filter_fields: list[str] | None = None,
    denied_fields: list[str] | None = None,
    allowed_tables: list[str] | None = None,
) -> dict:
    if isinstance(max_rows, bool) or not isinstance(max_rows, int) or max_rows < 1:
        raise ValueError(f"refusing: max_rows must be a positive integer, got {max_rows!r}")
    if tenant_value is not None and (not isinstance(tenant_field, str) or not tenant_field):
        raise ValueError("refusing: tenant_value requires a non-empty tenant_field")
    ast = parse_select_ast(sql)

    if allowed_tables is not None:
        allowed_tbls = {t.lower() for t in allowed_tables}
        raw_tbl = ast["from"]["table"].lower()
        schema_lower = ast["from"]["schema"].lower() if ast["from"].get("schema") else None
        qual_tbl = f"{schema_lower}.{raw_tbl}" if schema_lower else raw_tbl
        permitted = (
            (qual_tbl in allowed_tbls or (schema_lower == "public" and raw_tbl in allowed_tbls))
            if schema_lower
            else (raw_tbl in allowed_tbls)
        )
        if not permitted:
            raise ValueError(f"refusing: table '{qual_tbl}' not in allowed_tables")

    allowed_cols = {f.split(".")[0].lower() for f in allowed_fields}
    denied_cols = {f.lower() for f in (denied_fields or [])}

    if allowed_filter_fields is not None or denied_cols:
        permitted = set(allowed_cols) | {f.lower() for f in (allowed_filter_fields or [])}
        if tenant_field:
            permitted.add(tenant_field.lower())
        if ast["where"]:
            for col in collect_expr_columns(ast["where"]):
                lcol = col.lower()
                if lcol in denied_cols:
                    raise ValueError(f"refusing: WHERE references denied column '{col}'")
                if allowed_filter_fields is not None and lcol not in permitted:
                    raise ValueError(f"refusing: WHERE references unauthorized filter column '{col}'")
        for o in ast["order_by"]:
            col = o["column"]
            lcol = col.lower()
            if lcol in denied_cols:
                raise ValueError(f"refusing: ORDER BY references denied column '{col}'")
            if allowed_filter_fields is not None and lcol not in permitted:
                raise ValueError(f"refusing: ORDER BY references unauthorized sort column '{col}'")

    removed: list[str] = []
    if ast["columns"] == "*":
        seen_lower: set[str] = set()
        seen: list[str] = []
        for f in allowed_fields:
            top = f.split(".")[0]
            ltop = top.lower()
            if ltop not in seen_lower and ltop not in denied_cols:
                seen_lower.add(ltop)
                seen.append(top)
        if not seen:
            raise ValueError("DENY: no allowed fields remain for SELECT *")
        alias = ast["from"].get("alias")
        kept = [{"table": alias, "column": c, "alias": None} for c in seen]
        removed.append("*")
    else:
        kept = []
        for c in ast["columns"]:
            lcol = c["column"].lower()
            if lcol in denied_cols or lcol not in allowed_cols:
                removed.append(c["column"])
            else:
                kept.append(c)
        if not kept:
            raise ValueError("DENY: no allowed fields remain")

    limit = min(ast["limit"] if ast["limit"] is not None else max_rows, max_rows)
    eff_where = ast["where"]
    if tenant_field and tenant_value:
        if not IDENT_RE.match(tenant_field):
            raise ValueError(f"refusing: invalid tenant_field '{tenant_field}'")
        alias = ast["from"].get("alias")
        tenant_pred = {
            "kind": "cmp",
            "op": "=",
            "left": {"kind": "column", "table": alias, "column": tenant_field},
            "right": {"kind": "literal", "value_type": "string", "value": tenant_value},
        }
        eff_where = (
            {"kind": "and", "left": {"kind": "paren", "expr": eff_where}, "right": tenant_pred}
            if eff_where
            else tenant_pred
        )

    narrowed = {
        "distinct": ast["distinct"],
        "columns": kept,
        "from": ast["from"],
        "where": eff_where,
        "order_by": ast["order_by"],
        "limit": limit,
        "offset": ast["offset"],
    }
    return {"effective_sql": serialize_select_ast(narrowed), "removed_fields": removed}
