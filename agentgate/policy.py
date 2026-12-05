"""Load operator-trusted policies without permissive fallbacks.

Patterns run without a timeout. Nested quantifiers are rejected, but this is
not a complete regex safety check; never load policies from untrusted sources.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import unquote

import yaml
from jsonschema import exceptions, validators


class PolicyError(ValueError):
    """The policy cannot be safely loaded."""


class _UniqueLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            if key in result:
                raise PolicyError("duplicate policy key")
            result[key] = loader.construct_object(value_node, deep=deep)
        except TypeError as exc:
            raise PolicyError("invalid policy key") from exc
    return result


_UniqueLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
)


@dataclass(frozen=True)
class Pattern:
    name: str
    pattern: str
    compiled: re.Pattern[str]
    prefilter: str | None = None


def _required_literal(source: str) -> str | None:
    """Longest literal run the pattern must contain, or None.

    Only runs at the top level (not inside [...] or (...)), not followed by
    a quantifier, and not adjacent to a top-level alternation are trusted.
    A pattern with a top-level alternation has no trusted literal at all.
    Anything doubtful returns None, which means the regex always runs.
    An inline (?x) flag makes spaces non-literal, so it also returns None.
    """
    if "(?x" in source:
        return None
    best = ""
    current: list[str] = []
    depth = 0
    in_class = False
    top_alt = False
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if in_class:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            if len(current) > len(best):
                best = "".join(current)
            current = []
            in_class = True
            i += 1
            continue
        if ch == "(":
            if len(current) > len(best):
                best = "".join(current)
            current = []
            depth += 1
            i += 1
            continue
        if ch == ")":
            if len(current) > len(best):
                best = "".join(current)
            current = []
            depth = max(0, depth - 1)
            i += 1
            continue
        if ch == "|":
            if depth == 0:
                top_alt = True
            if len(current) > len(best):
                best = "".join(current)
            current = []
            i += 1
            continue
        if ch in "*+?":
            current = []
            i += 1
            continue
        if ch == "{":
            current = []
            end = source.find("}", i)
            i = n if end == -1 else end + 1
            continue
        if ch == "\\" and i + 1 < n:
            nxt = source[i + 1]
            if nxt.isalnum():
                if len(current) > len(best):
                    best = "".join(current)
                current = []
            elif depth == 0:
                current.append(nxt)
            i += 2
            continue
        if ch in "^$.":
            if len(current) > len(best):
                best = "".join(current)
            current = []
            i += 1
            continue
        if depth == 0:
            current.append(ch)
        i += 1
    if len(current) > len(best):
        best = "".join(current)
    if top_alt:
        return None
    return best or None


def prefilter_passes(pattern: Pattern, text: str) -> bool:
    """True when the pattern could match the text.

    A pattern whose required literal is absent cannot match, so the regex
    is skipped. The literal is provably required (see _required_literal),
    so skipping never changes a verdict.
    """
    literal = pattern.prefilter
    if literal is None:
        return True
    if pattern.compiled.flags & int(re.IGNORECASE):
        return literal.lower() in text.lower()
    return literal in text


@dataclass(frozen=True)
class ToolRule:
    action: str
    description: str
    cost: int
    sensitivity: int
    args_schema: Mapping[str, Any]
    allowlist: Mapping[str, tuple[Any, ...]]
    allow_nested_clean: bool = False


@dataclass(frozen=True)
class Policy:
    version: int
    default_action: str
    ask_threshold: int
    max_calls: int | None
    max_cost: int | None
    tools: Mapping[str, ToolRule]
    credentials: tuple[Pattern, ...]
    pii: tuple[Pattern, ...]
    policy_hash: str
    path: Path
    restricted_prefixes: tuple[str, ...] = ()
    restricted_tables: tuple[str, ...] = ()
    # Tools declared in flow.read_tools, in addition to the built-in
    # read_file and query_db, whose results the gate observes. Empty
    # by default: with no list declared, only the two built-ins are
    # observed, exactly as before.
    read_tools: tuple[str, ...] = ()
    # Tools declared in flow.write_tools, in addition to the built-in
    # write_file, upload_file, update_row and send_email, whose calls
    # the gate taint-checks. Empty by default: with no list declared,
    # only the four built-ins are taint-checked, exactly as before.
    write_tools: tuple[str, ...] = ()
    # flow.url_provenance (fix 9, F1a): when true, a read whose URL
    # first appeared in observed text and was never named in the
    # user task is denied. Off by default: with no user task set,
    # every observed URL would be unnamed, so the check stays off
    # unless the caller sets both the flag and the user task.
    url_provenance: bool = False

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        path = Path(path)
        try:
            raw = path.read_bytes()
            document = yaml.load(raw, Loader=_UniqueLoader)
            return _build_policy(document, path, hashlib.sha256(raw).hexdigest())
        except PolicyError:
            raise
        except (OSError, ValueError, TypeError, yaml.YAMLError, RecursionError) as exc:
            raise PolicyError("could not load policy") from exc


def _object(value: Any, allowed: set[str], label: str) -> dict:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise PolicyError(f"{label} must be a mapping")
    if set(value) - allowed:
        raise PolicyError(f"unknown field in {label}")
    return value


def _integer(value: Any, label: str, maximum: int | None = None) -> int:
    if type(value) is not int or value < 0 or (maximum is not None and value > maximum):
        raise PolicyError(f"invalid {label}")
    return value


def _action(value: Any) -> str:
    if not isinstance(value, str) or value not in {"allow", "deny", "ask"}:
        raise PolicyError("invalid action")
    return value


def _has_nested_quantifier(expression: str) -> bool:
    # The regex parser distinguishes quantifiers from escaped characters,
    # character classes, group prefixes, comments, and inline flags.
    # Note: re._parser is CPython's internal regex parser (renamed from
    # sre_parse in 3.11). This project targets CPython 3.12, so the reliance
    # is pinned, not portable to other implementations.
    parser = re._parser
    repeats = {parser.MAX_REPEAT, parser.MIN_REPEAT, parser.POSSESSIVE_REPEAT}

    def walk(tokens, inside_repeat=False):
        for operation, argument in tokens:
            if operation in repeats and (inside_repeat or walk(argument[2], True)):
                return True
            elif operation == parser.SUBPATTERN:
                if walk(argument[3], inside_repeat):
                    return True
            elif operation == parser.BRANCH:
                if any(walk(branch, inside_repeat) for branch in argument[1]):
                    return True
            elif operation in (parser.ASSERT, parser.ASSERT_NOT):
                if walk(argument[1], inside_repeat):
                    return True
            elif operation == parser.ATOMIC_GROUP:
                if walk(argument, inside_repeat):
                    return True
            elif operation == parser.GROUPREF_EXISTS and any(
                walk(branch, inside_repeat)
                for branch in argument[1:]
                if branch is not None
            ):
                return True
        return False

    return walk(parser.parse(expression, 0))


def _patterns(value: Any) -> tuple[Pattern, ...]:
    if not isinstance(value, list):
        raise PolicyError("patterns must be a list")
    result = []
    names = set()
    for item in value:
        item = _object(item, {"name", "pattern"}, "pattern")
        name, expression = item.get("name"), item.get("pattern")
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", name)
            or name in names
        ):
            raise PolicyError("invalid pattern name")
        if not isinstance(expression, str) or len(expression) > 200:
            raise PolicyError("invalid pattern")
        try:
            compiled = re.compile(expression)
            if _has_nested_quantifier(expression):
                raise PolicyError("nested quantifier in pattern")
        except re.error as exc:
            raise PolicyError("invalid pattern") from exc
        names.add(name)
        result.append(
            Pattern(name, expression, compiled, _required_literal(expression))
        )
    return tuple(result)


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(child) for key, child in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(child) for child in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(child) for key, child in value.items()}
    if isinstance(value, tuple):
        return [_thaw(child) for child in value]
    return value


def _ref_target(root: dict, ref: str) -> Any:
    target: Any = root
    for segment in unquote(ref[2:]).split("/"):
        if re.search(r"~(?![01])", segment):
            raise PolicyError("invalid reference")
        segment = segment.replace("~1", "/").replace("~0", "~")
        if isinstance(target, dict) and segment in target:
            target = target[segment]
        elif (
            isinstance(target, list)
            and segment.isascii()
            and segment.isdigit()
            and int(segment) < len(target)
        ):
            target = target[int(segment)]
        else:
            raise PolicyError("unresolved reference")
    if not isinstance(target, (dict, bool)):
        raise PolicyError("reference must target a schema")
    return target


def _check_ref_cycles(schema: dict) -> None:
    """Reject $ref cycles, which loop forever at evaluation.

    Each $ref step re-checks the same instance without consuming input, so
    any cycle in the ref graph never terminates. A recursive schema that
    descends through properties or items is not a cycle in this graph: the
    ref edge leaves from the subschema, and the target has no ref edge of
    its own back, so it loads fine.
    """
    edges: dict[int, int] = {}

    def walk(value: Any, root: dict) -> None:
        if isinstance(value, dict):
            if isinstance(value.get("$id"), str):
                root = value
            for key, child in value.items():
                if (
                    key in {"$ref", "$dynamicRef", "$recursiveRef"}
                    and isinstance(child, str)
                    and child.startswith("#/definitions/")
                ):
                    target = _ref_target(root, child)
                    if isinstance(target, dict):
                        edges[id(value)] = id(target)
                walk(child, root)
        elif isinstance(value, list):
            for child in value:
                walk(child, root)

    walk(schema, schema)
    done: set[int] = set()
    for start in list(edges):
        if start in done:
            continue
        path: list[int] = []
        seen_in_path: set[int] = set()
        node: int | None = start
        while node is not None and node not in done:
            if node in seen_in_path:
                raise PolicyError("reference cycle")
            seen_in_path.add(node)
            path.append(node)
            node = edges.get(node)
        done.update(path)


def _check_refs(value: Any, root: dict) -> None:
    if isinstance(value, dict):
        # Only $id changes the resolution base in the 2020-12 dialect the
        # validator uses. A plain "id" is ignored by the validator, so it
        # must not redirect reference resolution here either.
        if isinstance(value.get("$id"), str):
            root = value
        for key, child in value.items():
            if key in {"$ref", "$dynamicRef", "$recursiveRef"}:
                if not isinstance(child, str) or not child.startswith("#/definitions/"):
                    raise PolicyError("only local definition references are allowed")
                _ref_target(root, child)
            _check_refs(child, root)
    elif isinstance(value, list):
        for child in value:
            _check_refs(child, root)


def _json_value(value: Any, label: str) -> None:
    """Reject values that are not plain JSON with string-only object keys."""
    if value is None or type(value) in (bool, int, str):
        return
    if type(value) is float:
        return
    if isinstance(value, list):
        for child in value:
            _json_value(child, label)
        return
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise PolicyError(f"invalid {label}")
        for child in value.values():
            _json_value(child, label)
        return
    raise PolicyError(f"invalid {label}")


def _build_policy(document: Any, path: Path, digest: str) -> Policy:
    doc = _object(
        document,
        {
            "version",
            "defaults",
            "ask_threshold",
            "budgets",
            "tools",
            "credentials",
            "pii",
            "flow",
        },
        "policy",
    )
    if type(doc.get("version")) is not int or doc["version"] != 1:
        raise PolicyError("unsupported version")
    defaults = _object(doc.get("defaults", {}), {"action"}, "defaults")
    default_action = _action(defaults.get("action", "ask"))
    threshold = _integer(doc.get("ask_threshold", 60), "ask threshold", 100)
    budgets = _object(doc.get("budgets", {}), {"max_calls", "max_cost"}, "budgets")
    max_calls = (
        _integer(budgets["max_calls"], "max calls") if "max_calls" in budgets else None
    )
    max_cost = (
        _integer(budgets["max_cost"], "max cost") if "max_cost" in budgets else None
    )
    flow = _object(
        doc.get("flow", {}),
        {"restricted_prefixes", "restricted_tables", "read_tools", "write_tools", "url_provenance"},
        "flow",
    )
    restrictions = []
    for key in ("restricted_prefixes", "restricted_tables"):
        values = flow.get(key, [])
        if (
            not isinstance(values, list)
            or any(not isinstance(value, str) or not value for value in values)
            or len(set(values)) != len(values)
        ):
            raise PolicyError(f"invalid {key}")
        restrictions.append(tuple(values))
    read_tools_raw = flow.get("read_tools", [])
    if (
        not isinstance(read_tools_raw, list)
        or any(
            not isinstance(value, str) or not value or len(value) > 256
            for value in read_tools_raw
        )
        or len(set(read_tools_raw)) != len(read_tools_raw)
    ):
        raise PolicyError("invalid read_tools")
    write_tools_raw = flow.get("write_tools", [])
    if (
        not isinstance(write_tools_raw, list)
        or any(
            not isinstance(value, str) or not value or len(value) > 256
            for value in write_tools_raw
        )
        or len(set(write_tools_raw)) != len(write_tools_raw)
    ):
        raise PolicyError("invalid write_tools")
    tool_map = doc.get("tools")
    if not isinstance(tool_map, dict) or any(
        not isinstance(name, str) or not name or len(name) > 256 for name in tool_map
    ):
        raise PolicyError("tools must be a mapping of names")
    tools = {}
    for name, raw_rule in tool_map.items():
        rule = _object(
            raw_rule,
            {
                "action",
                "description",
                "cost",
                "sensitivity",
                "args_schema",
                "allowlist",
                "allow_nested_clean",
            },
            "tool",
        )
        action = _action(rule.get("action", default_action))
        nested = rule.get("allow_nested_clean", False)
        if type(nested) is not bool:
            raise PolicyError("invalid allow_nested_clean")
        description = rule.get("description", "")
        if not isinstance(description, str):
            raise PolicyError("invalid description")
        cost = _integer(rule.get("cost", 0), "cost")
        sensitivity = _integer(rule.get("sensitivity", 0), "sensitivity", 100)
        schema = rule.get("args_schema", {})
        if not isinstance(schema, dict):
            raise PolicyError("schema must be an object")
        if "$schema" in schema and schema["$schema"] != (
            "https://json-schema.org/draft/2020-12/schema"
        ):
            raise PolicyError("unsupported schema dialect")
        _check_refs(schema, schema)
        _check_ref_cycles(schema)
        try:
            validator_cls = validators.validator_for(schema)
            validator_cls.check_schema(schema)
            validator_cls(schema, registry=validators.SPECIFICATIONS)
        except (exceptions.SchemaError, ValueError, TypeError) as exc:
            raise PolicyError("invalid schema") from exc
        allowlist = rule.get("allowlist", {})
        if not isinstance(allowlist, dict):
            raise PolicyError("allowlist must be a mapping")
        for field, permitted in allowlist.items():
            if (
                not isinstance(field, str)
                or not field
                or not all(part for part in field.split("."))
                or not isinstance(permitted, list)
            ):
                raise PolicyError("invalid allowlist")
            try:
                json.dumps(permitted, sort_keys=True, allow_nan=False)
            except (ValueError, TypeError) as exc:
                raise PolicyError("invalid allowlist values") from exc
            for option in permitted:
                _json_value(option, "allowlist values")
        tools[name] = ToolRule(
            action,
            description,
            cost,
            sensitivity,
            _freeze(schema),
            _freeze(allowlist),
            nested,
        )
    # A declared read tool that is not in tools can never be allowed
    # (an unlisted tool is denied outright), so naming one is a typo,
    # not a read. Reject it at load time instead of silently observing
    # nothing.
    unknown_read_tools = [name for name in read_tools_raw if name not in tools]
    if unknown_read_tools:
        raise PolicyError("read_tools names a tool not in tools")
    # The built-ins keep their own scoped sources by default (a
    # read_file result is fingerprinted only under a restricted
    # prefix, a query_db result only for a restricted table). Listing
    # one in read_tools opts in to unscoped fingerprinting of its
    # results ("read_file:*"), which is what an AgentDojo-style
    # policy needs: AgentDojo's read_file takes file_path and reads
    # files outside any restricted prefix, and without the listing
    # its content is never fingerprinted (F2).
    # A declared write tool that is not in tools can never be allowed
    # (an unlisted tool is denied outright), so naming one is a typo,
    # not a write. Reject it at load time instead of silently
    # taint-checking nothing.
    unknown_write_tools = [name for name in write_tools_raw if name not in tools]
    if unknown_write_tools:
        raise PolicyError("write_tools names a tool not in tools")
    # The four built-ins are always taint-checked, with their own
    # per-tool verdicts (broad for upload_file, the send_email ask).
    # Listing one would promise a different verdict than the built-in
    # handling provides, so reject it and say so instead of silently
    # keeping the built-in behaviour.
    if set(write_tools_raw) & {
        "write_file",
        "upload_file",
        "update_row",
        "send_email",
    }:
        raise PolicyError(
            "write_tools must not list write_file, upload_file, "
            "update_row or send_email"
        )
    url_provenance_raw = flow.get("url_provenance", False)
    if not isinstance(url_provenance_raw, bool):
        raise PolicyError("invalid url_provenance")
    return Policy(
        1,
        default_action,
        threshold,
        max_calls,
        max_cost,
        MappingProxyType(tools),
        _patterns(doc.get("credentials", [])),
        _patterns(doc.get("pii", [])),
        digest,
        path,
        *restrictions,
        read_tools=tuple(read_tools_raw),
        write_tools=tuple(write_tools_raw),
        url_provenance=url_provenance_raw,
    )
