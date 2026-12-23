"""Small SQL lexer and conservative SELECT-only classifier.

The lexer is deliberately dialect-agnostic and fail-closed: a
construct whose meaning differs between SQLite, PostgreSQL and
MySQL/MariaDB (backslash-escaped quotes, ``#`` comments, nested block
comments, dollar quoting, executable comments, ``--`` without a
following space) produces an ``invalid`` token instead of adopting
one dialect's reading, because the gate does not know which engine
will execute the checked SQL.

Classification and table extraction each run on both the raw SQL --
the string that will actually execute -- and its NFKC-normalized
reading. Checking only the normalized form is a differential:
fullwidth characters such as ``－－`` normalize to ``--``, so the
normalized reading sees a comment where SQLite sees a plain alias
and executes the rest of the query. Checking only the raw form
would miss the mirror image if a downstream layer normalizes before
executing. A query is allowed only when both readings allow it, and
the table set is the union of both readings (indeterminate if
either is).
"""

from __future__ import annotations

from dataclasses import dataclass

from .normalize import normalize_text


@dataclass(frozen=True)
class Token:
    kind: str
    value: str


def _dollar_quote_start(sql: str, i: int) -> bool:
    """True if sql[i:] opens a PostgreSQL dollar-quoted string ($$/$tag$)."""
    j = i + 1
    if j < len(sql) and sql[j] == "$":
        return True
    if j >= len(sql) or not (sql[j].isalpha() or sql[j] == "_"):
        return False
    j += 1
    while j < len(sql) and (sql[j].isalnum() or sql[j] == "_"):
        j += 1
    return j < len(sql) and sql[j] == "$"


def tokenize(sql: str) -> list[Token]:
    tokens = []
    i = 0
    while i < len(sql):
        ch = sql[i]
        if ch.isspace():
            i += 1
        elif sql.startswith("--", i):
            # MySQL only treats -- as a comment when whitespace or a
            # control character follows; "--x" is two minus signs
            # there and a comment elsewhere, so fail closed.
            if i + 2 < len(sql) and not (
                sql[i + 2].isspace() or ord(sql[i + 2]) < 0x20
            ):
                tokens.append(Token("invalid", sql[i:]))
                break
            ends = [
                pos
                for pos in (sql.find("\n", i + 2), sql.find("\r", i + 2))
                if pos >= 0
            ]
            i = len(sql) if not ends else min(ends) + 1
        elif sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            body = sql[i + 2 :] if end < 0 else sql[i + 2 : end]
            if (
                end < 0  # Unterminated: swallows the tail in some engines.
                or "/*" in body  # Nested comments nest only in PostgreSQL.
                # MySQL /*! ... */ and MariaDB /*M! ... */ executable comments.
                or body.startswith(("!", "M!"))
            ):
                tokens.append(Token("invalid", sql[i:]))
                break
            i = end + 2
        elif ch in "'\"`[":
            end_quote = "]" if ch == "[" else ch
            j = i + 1
            content = []
            while j < len(sql):
                if sql[j] == "\x00":
                    # NUL truncates the statement in C-based engines
                    # and is rejected or literal in others.
                    tokens.append(Token("invalid", sql[i:]))
                    return tokens
                if sql[j] == end_quote:
                    backslashes = 0
                    k = j - 1
                    while k > i and sql[k] == "\\":
                        backslashes += 1
                        k -= 1
                    if backslashes % 2 == 1:
                        # \' (or \" etc.) is an escaped quote in MySQL
                        # and PostgreSQL E'...' strings, but closes
                        # the literal in standard SQL/SQLite. An even
                        # run (\\) ends at the quote in both readings.
                        tokens.append(Token("invalid", sql[i:]))
                        return tokens
                    if j + 1 < len(sql) and sql[j + 1] == end_quote:
                        content.append(end_quote)
                        j += 2
                        continue
                    j += 1
                    break
                content.append(sql[j])
                j += 1
            else:
                tokens.append(Token("invalid", sql[i:]))
                break
            tokens.append(
                Token("literal" if ch == "'" else "identifier", "".join(content))
            )
            i = j
        elif ch == "#" or ch == "\\" or ch == "\x00":
            # # starts a MySQL line comment but is an operator or a
            # temp-table prefix elsewhere; a bare backslash is an
            # escape/operator in some engines and invalid in others.
            tokens.append(Token("invalid", sql[i:]))
            break
        elif ch == "$" and _dollar_quote_start(sql, i):
            tokens.append(Token("invalid", sql[i:]))
            break
        elif ch.isalnum() or ch in "_$":
            j = i + 1
            while j < len(sql) and (sql[j].isalnum() or sql[j] in "_$"):
                j += 1
            tokens.append(Token("word", sql[i:j]))
            i = j
        else:
            tokens.append(Token("punct", ch))
            i += 1
    return tokens


def _keyword(token: Token, name: str) -> bool:
    return token.kind == "word" and token.value.upper() == name


def _balanced_end(tokens: list[Token], start: int) -> int | None:
    if (
        start >= len(tokens)
        or tokens[start].value != "("
        or tokens[start].kind != "punct"
    ):
        return None
    depth = 0
    for i in range(start, len(tokens)):
        token = tokens[i]
        if token.kind == "punct" and token.value == "(":
            depth += 1
        elif token.kind == "punct" and token.value == ")":
            depth -= 1
            if depth == 0:
                return i
    return None


def _select_start(tokens: list[Token]) -> bool:
    if not tokens:
        return False
    if _keyword(tokens[0], "SELECT"):
        return True
    if not _keyword(tokens[0], "WITH"):
        return False
    i = 1
    if i < len(tokens) and _keyword(tokens[i], "RECURSIVE"):
        i += 1
    while i < len(tokens):
        if tokens[i].kind not in {"word", "identifier"}:
            return False
        i += 1
        if i < len(tokens) and tokens[i].kind == "punct" and tokens[i].value == "(":
            end = _balanced_end(tokens, i)
            if end is None:
                return False
            i = end + 1
        if i >= len(tokens) or not _keyword(tokens[i], "AS"):
            return False
        i += 1
        end = _balanced_end(tokens, i)
        if end is None or not _select_start(tokens[i + 1 : end]):
            return False
        i = end + 1
        if i < len(tokens) and tokens[i].kind == "punct" and tokens[i].value == ",":
            i += 1
            continue
        return i < len(tokens) and _keyword(tokens[i], "SELECT")
    return False


def _classify_one(sql: str) -> str | None:
    tokens = tokenize(sql)
    if any(token.kind == "invalid" for token in tokens):
        return "sql:not_select"
    if not _select_start(tokens):
        return "sql:not_select"
    semicolons = [
        i
        for i, token in enumerate(tokens)
        if token.kind == "punct" and token.value == ";"
    ]
    if semicolons and (len(semicolons) > 1 or semicolons[0] != len(tokens) - 1):
        return "sql:stacked"
    # A second statement needs no semicolon to run: "SELECT 1 DELETE FROM
    # customers" is two statements. String literals are literal tokens, so
    # "WHERE note = 'delete the file'" still allows, and identifiers such as
    # a column named update_count are not words in this set. REPLACE and
    # TRUNCATE are deliberately absent: both are scalar functions in some
    # dialects, so a bare word scan would deny legitimate SELECTs. GRANT
    # and REVOKE are absent for the same reason: neither is a SQLite
    # statement, so "SELECT grant FROM t" and "SELECT 1 AS grant" are
    # valid SQLite, and "SELECT 1 GRANT ..." is invalid SQL everywhere;
    # the stacked form is still caught by the semicolon check above.
    # This runs before the INTO check: "SELECT 1 INSERT INTO log VALUES (1)" is a
    # second statement, not a SELECT ... INTO.
    if any(
        token.kind == "word"
        and token.value.upper()
        in {"DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "CREATE"}
        for token in tokens
    ):
        return "sql:not_select"
    if any(
        _keyword(token, "INTO") and (i == 0 or not _keyword(tokens[i - 1], "AS"))
        for i, token in enumerate(tokens)
    ):
        return "sql:select_into"
    return None


def classify_sql(sql: str) -> str | None:
    """Deny reason, or None to allow. Both the raw and the
    NFKC-normalized reading must allow (see module docstring)."""
    reason = _classify_one(sql)
    if reason is not None:
        return reason
    normalized = normalize_text(sql)
    if normalized != sql:
        return _classify_one(normalized)
    return None


# Words that can never be a bare table name where a table is expected;
# seeing one there means extraction is uncertain, so fail closed
# instead of recording the keyword as a table and missing the source.
_CLAUSE_WORDS = {
    "WHERE",
    "GROUP",
    "ORDER",
    "LIMIT",
    "HAVING",
    "UNION",
    "EXCEPT",
    "INTERSECT",
    "RETURNING",
    "ON",
    "USING",
    "WINDOW",
    "FETCH",
    "OFFSET",
    "FOR",
    "INTO",
    "VALUES",
    "SET",
    "SELECT",
    "WITH",
    "AS",
}

# Modifiers that precede the actual table name after FROM/JOIN:
# PostgreSQL ONLY/LATERAL and Oracle TABLE(collection).
_TABLE_MODIFIERS = {"ONLY", "LATERAL", "TABLE"}


def _read_tables_one(sql: str) -> set[str] | None:
    tokens = tokenize(sql)
    if any(token.kind == "invalid" for token in tokens):
        return None
    depth = 0
    from_depths: set[int] = set()
    tables: set[str] = set()
    want_table = False
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token.kind == "punct" and token.value == "(":
            if want_table:
                # A parenthesized subquery can be scanned, but other constructs
                # are ambiguous; conservatively taint in either case.
                return None
            depth += 1
        elif token.kind == "punct" and token.value == ")":
            if want_table:
                return None
            from_depths.discard(depth)
            depth -= 1
            if depth < 0:
                return None
        elif token.kind == "word" and token.value.upper() in {"FROM", "JOIN"}:
            if want_table:
                # FROM JOIN t / FROM ONLY JOIN t: no table where one
                # was required (or a table literally named "only").
                return None
            want_table = True
            from_depths.add(depth)
        elif token.kind == "word" and token.value.upper() == "TABLE":
            if want_table:
                # FROM TABLE(collection): keep want_table so "(" fails closed.
                i += 1
                continue
            # PostgreSQL / MySQL 8+ query term (F24): UNION [ALL] TABLE t,
            # INTERSECT TABLE t, EXCEPT TABLE t, (TABLE t).
            want_table = True
            from_depths.add(depth)
        elif token.kind == "word" and token.value.upper() in {
            "WHERE",
            "GROUP",
            "ORDER",
            "LIMIT",
            "HAVING",
            "UNION",
            "EXCEPT",
            "INTERSECT",
            "RETURNING",
        }:
            if want_table:
                return None
            from_depths.discard(depth)
        elif token.kind == "punct" and token.value == "," and depth in from_depths:
            if want_table:
                return None
            want_table = True
        elif want_table:
            if token.kind == "word" and token.value.upper() in _TABLE_MODIFIERS:
                # FROM ONLY secrets / JOIN LATERAL t: the table name
                # is the next token. If no table follows (a table
                # actually named "only"), the clause-word / end
                # checks below fail closed.
                i += 1
                continue
            if token.kind not in {"word", "identifier"}:
                return None
            if token.kind == "word" and token.value.upper() in _CLAUSE_WORDS:
                return None
            name = token.value
            # Consume every dotted qualifier (schema.table,
            # catalog.schema.table, server.db.schema.table); the
            # table itself is the last component.
            while (
                i + 1 < len(tokens)
                and tokens[i + 1].kind == "punct"
                and tokens[i + 1].value == "."
            ):
                if i + 2 >= len(tokens) or tokens[i + 2].kind not in {
                    "word",
                    "identifier",
                }:
                    return None
                if (
                    tokens[i + 2].kind == "word"
                    and tokens[i + 2].value.upper() in _CLAUSE_WORDS
                ):
                    return None
                name = tokens[i + 2].value
                i += 2
            tables.add(name.casefold())
            want_table = False
        i += 1
    if want_table or depth != 0:
        return None
    return tables


def read_tables(sql: str) -> set[str] | None:
    """Return source names, or None when conservative extraction is
    uncertain. Union of the raw and NFKC-normalized readings; None
    if either reading is indeterminate (see module docstring)."""
    tables = _read_tables_one(sql)
    if tables is None:
        return None
    normalized = normalize_text(sql)
    if normalized != sql:
        other = _read_tables_one(normalized)
        if other is None:
            return None
        tables |= other
    return tables
