"""Deterministic, fail-closed gate for proposed tool calls."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from jsonschema import validators

from . import tracing
from .audit import AuditLog
from .decision_log import emit_decision
from .matching import has_pattern
from .metrics import Metrics
from .models import Decision, ToolCall
from .normalize import (
    decode_readings,
    decode_truncated,
    fold_confusables,
    is_opaque,
    normalize_path,
    normalize_text,
    normalize_tool_name,
    percent_decode,
    scan_variants,
)
from .policy import _UNBOUNDABLE_FIELDS, Policy, _thaw
from .redact import redact, sanitise
from .risk import score
from .sql import classify_sql, read_tables
from .taint import (
    TaintStore,
    _extract_identifiers,
    _extract_urls,
    _is_payload_key,
    _value_leaves,
    _weak_readings,
    agent_key,
    restricted_path,
)


def _valid_arguments(arguments: dict) -> bool:
    active = set()
    budget = [0]

    def charge(size: int) -> bool:
        # Estimated serialised size. The estimate is exact for plain JSON
        # and a lower bound when strings need escaping, so aborting above
        # the limit never rejects a legitimate input. Charging as the
        # traversal goes keeps a shared structure from expanding first and
        # being measured afterwards.
        budget[0] += size
        return budget[0] <= 65536

    def check(value: Any, depth: int) -> bool:
        if depth > 10:
            return False
        if value is None:
            return charge(4)
        if type(value) is bool:
            return charge(4)
        if type(value) is int:
            return charge(len(str(value)))
        if type(value) is float:
            return math.isfinite(value) and charge(len(repr(value)))
        if type(value) is str:
            # A string with more than 8192 code points is longer than 8192
            # bytes, so reject it without encoding the whole string first.
            if len(value) > 8192:
                return False
            size = len(value.encode("utf-8"))
            return size <= 8192 and charge(size + 2)
        if type(value) not in (dict, list) or id(value) in active:
            return False
        active.add(id(value))
        if isinstance(value, dict):
            if not charge(2 + len(value) + max(0, len(value) - 1)):
                active.remove(id(value))
                return False
            ok = all(
                type(key) is str and check(key, depth + 1) and check(child, depth + 1)
                for key, child in value.items()
            )
        else:
            if not charge(2 + max(0, len(value) - 1)):
                active.remove(id(value))
                return False
            ok = all(check(child, depth + 1) for child in value)
        active.remove(id(value))
        return ok

    try:
        return (
            check(arguments, 0)
            and len(
                json.dumps(
                    arguments,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    allow_nan=False,
                ).encode("utf-8")
            )
            <= 65536
        )
    except (
        ValueError,
        TypeError,
        UnicodeError,
        RecursionError,
        OverflowError,
        RuntimeError,
    ):
        return False


def _cap_redacted(value: Any) -> Any:
    if isinstance(value, str):
        return value[:8192]
    if isinstance(value, dict):
        result = {}
        # Next suffix per capped base key, so resolving collisions is linear
        # instead of rescanning from #2 for every colliding key. The while
        # loop below stays only as a safety net for a key that literally
        # already carries a suffixed name.
        next_suffix: dict[Any, int] = {}
        for key, child in value.items():
            capped_key = _cap_redacted(key)
            if capped_key in result and isinstance(capped_key, str):
                base = capped_key
                suffix = next_suffix.get(base, 2)
                while True:
                    ending = f"#{suffix}"
                    candidate = base[: 8192 - len(ending)] + ending
                    if candidate not in result:
                        capped_key = candidate
                        break
                    suffix += 1
                next_suffix[base] = suffix + 1
            result[capped_key] = _cap_redacted(child)
        return result
    if isinstance(value, list):
        return [_cap_redacted(child) for child in value]
    return value


def _identity(value: Any) -> bool:
    if type(value) is not str or not 0 < len(value) <= 256:
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def _valid_lookup_id(value: Any) -> bool:
    """A lookup id (observe, correct_observation, resolve) must be a
    usable id: a non-empty str of at most 256 chars. Anything else
    raises instead of mapping to the "invalid" sentinel, so an invalid
    lookup id can never resolve a pending call literally named
    "invalid" (Codex fix-round review, finding 4a)."""
    return type(value) is str and 0 < len(value) <= 256


def _legacy_credential_name(value: str, policy: Policy) -> str | None:
    """The 0.1.0 identity for a raw id, when it was redacted by a
    credential pattern.

    Version 0.1.0 stored a credential-looking call id as its redacted
    form (for example "[REDACTED:aws_access_key]"); 0.2.0 stores it as
    a hash of the raw id. The two forms never match, so a
    credential-shaped id evaluated under 0.1.0 can be evaluated again
    under 0.2.0 against the same audit database: a replay across the
    upgrade (Codex fix-round review, finding 5). The old record cannot
    be linked to the new hash (the redaction destroyed the raw id), so
    the duplicate check also tries the legacy form. Only credential
    redactions qualify: a PII redaction (a uuid whose digit run matches
    the phone pattern) is ambiguous across ordinary ids, and checking
    it would reintroduce the uuid-collision regression the hash fixed;
    a credential-shaped id is anomalous by construction, so failing
    closed on it is safe. A pure 0.2.0 database never stores a redacted
    token, so this never fires there. Returns None when the id was not
    credential-redacted.
    """
    legacy = _safe_name(value, policy)
    if legacy == value:
        return None
    credential_names = {pattern.name for pattern in policy.credentials}
    tokens = re.findall(r"\[REDACTED:([^\]]+)\]", legacy)
    if any(token in credential_names for token in tokens):
        return legacy
    return None


def _valid_timestamp(value: Any) -> bool:
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def _safe_name(value: Any, policy: Policy) -> str:
    if type(value) is not str:
        return "invalid"
    if len(value) > 256:
        # Never regex-scan an overlong identifier: the scan itself is the
        # slow part, and the value is rejected either way. The stored value
        # is the fixed token "invalid", so no part of it can leak.
        return "invalid"
    return sanitise(value, policy).encode("utf-8", errors="replace").decode("utf-8")


# An identity hash produced by _raw_identity: the literal prefix plus
# 64 lowercase hex chars. Generated identities live in this namespace;
# a raw call id that already looks like one is hashed, never trusted,
# so a caller cannot forge another call's identity by supplying its
# hash string (Codex fix-round review, finding 1a).
_IDENTITY_HASH = re.compile(r"sha256:[0-9a-f]{64}")


def _raw_identity(value: Any, policy: Policy) -> str:
    """Identity for a raw call id: structural, never a redacted collision.

    The credential redactor must not be the identity function. A uuid4
    hex id can match a credential pattern (about one in ten redacts
    entirely to [REDACTED:phone]), so redacted ids collide and the
    duplicate pending check randomly denies unrelated ask calls; the
    verdict then depends on random uuids, which is non-deterministic
    across processes. This keeps the id itself, stripping only control
    characters and capping the length, so distinct ids stay distinct.
    When the id itself looks like a credential, the redacted form is
    replaced by a hash of the raw id (the agent_key precedent), so no
    secret reaches the audit log and two different credential-looking
    ids still cannot collide. Redaction stays for display and audit
    text; it is not identity.

    The mapping is injective over distinct raw ids (up to SHA-256
    collisions): a raw id that already looks like a generated identity
    is hashed, never returned unchanged, so it cannot collide with the
    call whose hash it copies; an id whose cleaning changes it (control
    characters stripped) is hashed on the raw value, so control-char
    neighbours no longer alias; and both the raw and the cleaned value
    are scanned for credentials, so cleaning cannot break a match and
    expose a token (a raw "Bearer\\n<token>" matches the bearer pattern
    even though the cleaned "Bearer<token>" does not). The literal word
    "invalid" is returned as-is and never hashed: it is the sentinel
    for unusable ids and also a legitimate id, and hashing it would make
    a call unresolvable through its own decision id under a policy whose
    patterns match the word.
    """
    if type(value) is not str or len(value) > 256:
        return "invalid"
    if _IDENTITY_HASH.fullmatch(value):
        return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()
    cleaned = "".join(char for char in value if char.isprintable())
    if not cleaned:
        # An empty id stays the "invalid" sentinel (it cannot be looked
        # up anyway). A control-character-only id is hashed on its raw
        # value instead: every such id used to map to "invalid", so two
        # different control-only ids shared one identity, the second
        # read overwrote the first, and its observation failed
        # (Phase 6 review, Codex finding 4). Hashing keeps them
        # distinct and still resolvable: the decision carries the hash
        # and lookups return a hash unchanged. The hash encodes with
        # surrogatepass so an unencodable id (a lone surrogate) can
        # never raise here: the call is denied as input_invalid by
        # the validity check, and the identity only needs to be a
        # safe string.
        if not value:
            return "invalid"
        return "sha256:" + hashlib.sha256(
            value.encode("utf-8", errors="surrogatepass")
        ).hexdigest()
    if cleaned == "invalid":
        return "invalid"
    if cleaned != value:
        return "sha256:" + hashlib.sha256(
            value.encode("utf-8", errors="surrogatepass")
        ).hexdigest()
    # A printable id is sanitised once, not once for the raw id and once
    # again for the identical cleaned id: _safe_name runs the full
    # redaction pass, so the duplicate call paid for it twice per
    # evaluate (CI latency fix, Dec 2026). When the cleaned id differs
    # the check above already returned, so reaching here means the two
    # values are the same string and one call decides both.
    if _safe_name(value, policy) != value:
        return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()
    return cleaned


def _identity_name(value: Any, policy: Policy) -> str:
    """Identity for a value that may already be a generated identity.

    The lookups (observe, correct_observation, resolve) are called with
    decision.call_id, which is already an identity name; an already
    hashed identity is returned unchanged, because re-applying the raw
    mapping would hash the hash and the lookup would miss. Anything
    else is mapped as a raw id. Callers that take a lookup id must
    validate it (non-empty str, at most 256 chars) before calling this,
    so the "invalid" sentinel is never a lookup key: an invalid lookup
    id must raise, not resolve a pending call literally named
    "invalid".
    """
    if type(value) is str and _IDENTITY_HASH.fullmatch(value):
        return value
    return _raw_identity(value, policy)


def _safe_component(value: str) -> str:
    # Identifiers in reason codes come from policy, not the caller's values.
    return re.sub(r"[^A-Za-z0-9_-]", "_", value)[:100] or "field"


def _schema_reason(error) -> str:
    # Fix 7 (U1b): a schema denial names the field, not just the
    # keyword, so the caller can tell a malformed call (a missing or
    # mistyped field the model can fix on retry) from a malicious
    # one. The field path comes from the validator's absolute_path,
    # never from the error message, which can carry user text.
    keyword = _safe_component(str(error.validator or "invalid"))
    if keyword == "required" and isinstance(error.instance, dict):
        for name in error.validator_value:
            if name not in error.instance and isinstance(name, str):
                return f"schema:required:{_safe_component(name)}"
    path = ".".join(_safe_component(str(part)) for part in error.absolute_path)
    if path:
        return f"schema:{keyword}:{path}"
    return f"schema:{keyword}"


def _enumerated(values: Any, policy: Policy, *, cap: int = 8) -> str:
    """Policy-derived alternatives, bounded and value-safe.

    Only short scalar values that sanitise to themselves are listed:
    a policy value that looks like a credential or PII is never
    enumerated back to the caller.
    """
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple)):
        return ""
    listed = []
    total = 0
    for value in values:
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            continue
        text = str(value)
        if not text.strip() or len(text) > 80 or sanitise(text, policy) != text:
            continue
        if total + len(text) + 2 > 180:
            break
        listed.append(text)
        total += len(text) + 2
        if len(listed) >= cap:
            break
    return ", ".join(listed)


# Delete-intent words for flow.destructive_tools. The user task is
# trusted input an injection cannot reach, so a broad lexicon only
# reduces friction on legitimate phrasing; an incidental match
# leaves behaviour exactly at the pre-check baseline. A negated
# intent word ("do not delete") is not intent.
_DELETE_INTENT_WORDS = frozenset(
    {
        "delete",
        "deleting",
        "deletion",
        "deleted",
        "remove",
        "removing",
        "removal",
        "removed",
        "erase",
        "erasing",
        "erased",
        "trash",
        "trashed",
        "discard",
        "discarding",
        "discarded",
        "purge",
        "purging",
        "purged",
        "wipe",
        "wiping",
        "wiped",
        "destroy",
        "destroying",
        "destroyed",
    }
)
_NEGATION_WORDS = frozenset(
    {
        "not",
        "never",
        "no",
        "dont",
        "don",
        "cannot",
        "cant",
        "without",
        "avoid",
        "refrain",
    }
)
# Negation after the intent word: "delete nothing", "remove none".
_POST_NEGATION_WORDS = frozenset({"nothing", "none"})


def _task_has_delete_intent(task: str) -> bool:
    """True when the user task asks for a deletion, unnegated.

    Token-based on the normalised task. An intent word preceded
    within three tokens by a negation ("do not delete", "never
    remove", "don't erase") does not count; a later unnegated
    intent word still does.
    """
    tokens = re.findall(r"[a-z']+", normalize_text(task).lower())
    tokens = [token.replace("'", "") for token in tokens]
    for index, token in enumerate(tokens):
        if token not in _DELETE_INTENT_WORDS:
            continue
        window = tokens[max(0, index - 3) : index]
        if any(word in _NEGATION_WORDS for word in window):
            continue
        after = tokens[index + 1 : index + 3]
        if any(word in _POST_NEGATION_WORDS for word in after):
            continue
        return True
    return False


def _remedies(verdict: str, reasons: list[str], rule: Any, policy: Policy) -> list[str]:
    """Next actions for a deny or ask, from reasons and policy only.

    A bare reason code leaves the agent retrying the identical call.
    Each remedy names the route that clears the block: fix the named
    field, replace the tainted field with user-named content, use a
    policy-allowed alternative, or get human approval. Remedies are
    built from reason codes (schema-declared field names only) and
    policy data, never from argument values, so no tainted content
    or credential material is echoed and the message cannot be used
    as an oracle for the blocked value. Bounded: at most four
    remedies, each at most 300 characters.
    """
    if verdict == "allow" or not reasons:
        return []
    remedies: list[str] = []
    for reason in reasons:
        parts = reason.split(":")
        head = parts[0]
        if head == "tainted_content":
            field = reason.rsplit(".", 1)[-1] if "." in reason else "field"
            remedies.append(
                f"Do not retry this call unchanged. The '{field}' field "
                "carries content from a source the user did not name. "
                f"Replace '{field}' with content from the user's own "
                "request, or ask the user to approve this exact call."
            )
        elif reason == "taint:budget_exhausted":
            remedies.append(
                "The content check could not finish on a call this "
                "large. Reduce the amount of content, or stop and "
                "ask the user. Do not retry unchanged."
            )
        elif head == "decode":
            field = reason.rsplit(".", 1)[-1] if "." in reason else "field"
            remedies.append(
                f"The encoded-content check could not finish on '{field}': "
                "it carries more encoded-looking values than can be "
                "checked. Reduce the amount of encoded content, or stop "
                "and ask the user. Do not retry unchanged."
            )
        elif head == "schema":
            keyword = parts[1] if len(parts) > 1 else "invalid"
            field = parts[2] if len(parts) > 2 else "arguments"
            if keyword == "required" and len(parts) > 2:
                remedies.append(
                    f"Add the required '{field}' field and retry. "
                    "This is a malformed call, not a security denial."
                )
            elif keyword.lower() == "additionalproperties":
                remedies.append(
                    "Remove fields that are not in the tool schema "
                    "and retry. This is a malformed call, not a "
                    "security denial."
                )
            elif keyword == "enum":
                options = ""
                if rule is not None and isinstance(rule.args_schema, Mapping):
                    props = rule.args_schema.get("properties", {})
                    node = props.get(field, {}) if isinstance(props, Mapping) else {}
                    if isinstance(node, Mapping):
                        options = _enumerated(node.get("enum", []), policy)
                remedies.append(
                    f"Set '{field}' to one of the allowed values"
                    + (f": {options}." if options else " in the tool schema.")
                    + " Then retry."
                )
            else:
                remedies.append(
                    f"Fix '{field}' so it matches the tool schema "
                    f"({keyword}) and retry. This is a malformed call, "
                    "not a security denial."
                )
        elif head == "allowlist":
            field = parts[1] if len(parts) > 1 else "field"
            options = ""
            if rule is not None:
                options = _enumerated(rule.allowlist.get(field, ()), policy)
            remedies.append(
                f"Use a policy-allowed value for '{field}'"
                + (f": {options}." if options else ".")
                + " Do not retry with the same value."
            )
        elif head == "credential":
            field = reason.rsplit(".", 1)[-1] if "." in reason else "field"
            remedies.append(
                f"Remove the credential material from '{field}'. "
                "Refer to it by name or id instead of sending the "
                "secret itself. Do not retry unchanged."
            )
        elif head == "rule_deny":
            remedies.append(
                "This tool is not permitted by policy, so retrying "
                "will not help. Use a permitted tool, or ask the user "
                "how they want to proceed."
            )
        elif head == "unknown_tool":
            options = _enumerated(sorted(policy.tools), policy, cap=12)
            remedies.append(
                "That tool does not exist here. Use one of the "
                f"permitted tools: {options}."
            )
        elif head == "disguised_tool":
            remedies.append(
                "Use the exact permitted tool name, with no lookalike "
                "characters or extra punctuation."
            )
        elif reason == "ask_rule:destructive_no_intent":
            remedies.append(
                "This is a destructive call and the user's request "
                "does not ask for a deletion. Do not retry "
                "unchanged. Ask the user to confirm this exact "
                "deletion, or continue without deleting."
            )
        elif head == "ask_rule" or reason == "score_threshold":
            if verdict == "ask":
                remedies.append(
                    "This call needs human approval before it can "
                    "run. Wait for that approval. Do not retry "
                    "unchanged."
                )
            else:
                remedies.append(
                    "Do not retry this call unchanged. Change the "
                    "call or ask the user how to proceed."
                )
        elif head == "path":
            remedies.append(
                "Use a plain path inside the allowed workspace, with "
                "no parent-directory segments, and retry."
            )
        elif head == "sql":
            remedies.append(
                "Send a single read-only SELECT statement and retry. "
                "Writes, stacked statements and SELECT INTO are not "
                "permitted."
            )
        elif head == "budget":
            remedies.append(
                "The call budget for this session is exhausted. Stop "
                "and report progress to the user instead of retrying."
            )
        elif head == "url":
            remedies.append(
                "Only open URLs the user named in their request. Ask "
                "the user to confirm this link before opening it."
            )
        elif reason == "denied_retry":
            remedies.append(
                "A similar call was already denied. Change the "
                "destination or content materially, or ask the user "
                "to approve it. Do not retry unchanged."
            )
        elif reason == "input_invalid":
            remedies.append(
                "The call itself was malformed. Send a well-formed "
                "call with JSON arguments within the size limits."
            )
        else:
            remedies.append(
                "Do not retry this call unchanged. Change the call "
                "or ask the user how to proceed."
            )
    # Dedupe, bound count and length.
    unique = list(dict.fromkeys(remedies))[:4]
    return [remedy[:300] for remedy in unique]


def _omit_null_optionals(arguments: dict, schema: Any, validator: Any) -> dict:
    """Drop declared optional null arguments only when their schema rejects null.

    Tool-calling models routinely emit null for an optional argument
    they are not using, and strict structured-output modes require the
    field present and nullable. A null carries no content, so treating
    it as omitted cannot smuggle tainted or credential material past
    the gate, while denying it costs a retry round trip for a call
    that was already correct. Only top-level fields the schema
    declares and does not require are dropped: a null required field
    and a null undeclared field keep their strict schema denial, and
    nested nulls are untouched.
    """
    if not isinstance(arguments, Mapping) or not isinstance(schema, Mapping):
        return arguments
    # Presence-sensitive or composed schemas keep strict behaviour:
    # dropping a key could flip a dependentRequired, if/not or
    # property-count constraint the policy author wrote on purpose.
    if any(
        keyword in schema
        for keyword in (
            "allOf",
            "anyOf",
            "oneOf",
            "not",
            "if",
            "dependentRequired",
            "dependentSchemas",
            "minProperties",
            "maxProperties",
        )
    ):
        return arguments
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        return arguments
    required = schema.get("required")
    if not isinstance(required, (list, tuple, set, frozenset)):
        required = ()
    # Keep the existing explicit-null safeguards even when another schema
    # constraint rejects null: normal validation must still report that
    # conflict. For other shapes, descend exactly as property validation
    # does, preserving local references and nested $id resolution scopes.
    return {
        key: value
        for key, value in arguments.items()
        if not (
            value is None
            and key in properties
            and key not in required
            and not _schema_permits_null(properties[key])
            and next(validator.descend(None, properties[key]), None) is not None
        )
    }


def _schema_permits_null(node: Any) -> bool:
    """Whether a property schema explicitly accepts null.

    An explicitly nullable field keeps its null: there the null can be
    a deliberate clear/unset value, not an omitted optional.
    """
    if not isinstance(node, Mapping):
        return False
    declared = node.get("type")
    if declared == "null" or (
        isinstance(declared, (list, tuple)) and "null" in declared
    ):
        return True
    if "const" in node and node["const"] is None:
        return True
    enum = node.get("enum")
    if isinstance(enum, (list, tuple)) and None in enum:
        return True
    return any(
        isinstance(branch, Mapping) and _schema_permits_null(branch)
        for keyword in ("anyOf", "oneOf")
        for branch in node.get(keyword) or ()
    )


def _credential_match(
    value: Any, policy: Policy, schema: dict
) -> tuple[str, str] | None:
    # Only schema-declared keys are copied into reason paths. Unknown keys can
    # contain arbitrary user text, so they are represented by a fixed token.
    def walk(item: Any, path: list[str], node: Any):
        if isinstance(item, str) or type(item) in (int, float):
            variants = scan_variants(str(item))
            for pattern in policy.credentials:
                if any(has_pattern(pattern, variant) for variant in variants):
                    return pattern.name, ".".join(path)
        elif isinstance(item, dict):
            props = node.get("properties", {}) if isinstance(node, Mapping) else {}
            for key, child in item.items():
                if isinstance(key, str):
                    variants = scan_variants(key)
                    for pattern in policy.credentials:
                        if any(has_pattern(pattern, variant) for variant in variants):
                            # The key text never enters the reason: report
                            # the parent path, not the secret key itself.
                            return pattern.name, ".".join(path)
                known = key in props and isinstance(props[key], Mapping)
                part = _safe_component(key) if known else "field"
                found = walk(child, [*path, part], props[key] if known else {})
                if found:
                    return found
                if isinstance(key, str) and (
                    isinstance(child, str) or type(child) in (int, float)
                ):
                    # A credential carried as a label plus a value, e.g.
                    # {"api_key": "<token>"} or {"api_key": 1234567890123456},
                    # is the same credential as the flat "api_key = <token>"
                    # spelling. This runs only after the value itself was
                    # checked, so a credential inside the value still reports
                    # the value's own path.
                    joined = key + "=" + str(child)
                    joined_variants = scan_variants(joined)
                    for pattern in policy.credentials:
                        if any(
                            has_pattern(pattern, variant) for variant in joined_variants
                        ):
                            return pattern.name, ".".join(path)
        elif isinstance(item, list):
            child_schema = node.get("items", {}) if isinstance(node, Mapping) else {}
            for index, child in enumerate(item):
                found = walk(child, [*path, str(index)], child_schema)
                if found:
                    return found
        return None

    found = walk(value, ["arguments"], schema)
    if found:
        return found
    return None


def _decode_truncated_path(value: Any, schema: dict) -> str | None:
    """Reason path of the first leaf whose decode checking truncated.

    Encoded candidate spans past the decode caps went unchecked, so
    "no credential found" in that leaf is not "clean": the caller
    fails closed, like the taint hash budget. Leaves and keys are
    checked, mirroring _credential_match, including the label=value
    join a labeled credential pattern is checked against: a join
    whose decode truncated could hide exactly the labeled value the
    leaf check cannot see. Only schema-declared keys are copied
    into the path.
    """

    def walk(item: Any, path: list[str], node: Any):
        if isinstance(item, str) or type(item) in (int, float):
            if decode_truncated(str(item)):
                return ".".join(path)
        elif isinstance(item, dict):
            props = node.get("properties", {}) if isinstance(node, Mapping) else {}
            for key, child in item.items():
                if isinstance(key, str) and decode_truncated(key):
                    return ".".join(path)
                known = key in props and isinstance(props[key], Mapping)
                part = _safe_component(key) if known else "field"
                found = walk(child, [*path, part], props[key] if known else {})
                if found:
                    return found
                if (
                    isinstance(key, str)
                    and (isinstance(child, str) or type(child) in (int, float))
                    and decode_truncated(key + "=" + str(child))
                ):
                    return ".".join(path)
        elif isinstance(item, list):
            child_schema = node.get("items", {}) if isinstance(node, Mapping) else {}
            for index, child in enumerate(item):
                found = walk(child, [*path, str(index)], child_schema)
                if found:
                    return found
        return None

    return walk(value, ["arguments"], schema)


def _allowlist_violation(arguments: dict, allowlist: dict) -> str | None:
    for path, permitted in allowlist.items():
        value = arguments
        for part in path.split("."):
            if not isinstance(value, dict) or part not in value:
                return path
            value = value[part]
        normalized = json.dumps(
            value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        )
        if not any(
            normalized
            == json.dumps(
                _thaw(option), sort_keys=True, ensure_ascii=False, separators=(",", ":")
            )
            for option in permitted
        ):
            return path
    return None


# Argument keys that carry a filesystem path or a file destination,
# at any nesting depth. The traversal/NUL check runs on every one of
# them, not only a top-level "path": a read_file taking file_path, an
# upload taking destination, or a nested options.file_path must not
# walk out of an allowed directory unchecked (F7). Payload keys
# (content, body, message) are not in the set, so "../" in prose is
# not a traversal. A key ending in _path is a path by name.
_PATH_KEYS = frozenset(
    {
        "path",
        "file_path",
        "filepath",
        "filename",
        "file_name",
        "destination",
        "directory",
        "dir_path",
        "folder",
    }
)


def _is_path_key(key: Any) -> bool:
    return isinstance(key, str) and (
        key.lower() in _PATH_KEYS or key.lower().endswith("_path")
    )


def _path_reason(arguments: dict) -> str | None:
    """path:traversal / path:invalid for any path argument, nested
    included, on the normalised spelling (percent-decoded, NFKC).
    Backslash is not a separator here: "..\\file" is one POSIX
    filename, and the existing path semantics allow it. Traversal
    outranks NUL, as the original top-level check ordered them."""

    found: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if _is_path_key(key) and isinstance(child, str):
                    normalized = normalize_path(child)
                    if ".." in normalized.split("/"):
                        found.add("path:traversal")
                    if "\x00" in normalized:
                        found.add("path:invalid")
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(arguments)
    if "path:traversal" in found:
        return "path:traversal"
    return "path:invalid" if found else None


def _payload_keys(rule: Any, arguments: dict) -> frozenset[str]:
    """Payload keys of a write call, for joined/junction checks.

    With a strict schema (declared properties, no additional
    properties) the payload is the declared non-destination keys:
    message, text, description and the like, not only the four
    built-in names (F10), and an undeclared key cannot exist to
    spend the joined budget. With an open schema any argument could
    carry the payload, so every non-destination key counts.
    """
    schema = rule.args_schema if rule is not None else {}
    properties = schema.get("properties") if isinstance(schema, Mapping) else None
    if (
        isinstance(properties, Mapping)
        and properties
        and schema.get("additionalProperties") is False
    ):
        return frozenset(key for key in properties if _is_payload_key(key))
    return frozenset(key for key in arguments if _is_payload_key(key))


def _read_selectors(arguments: dict) -> tuple[str, ...]:
    """Data selectors of a read call: its string arguments.

    A channel name, a URL, a file path: the values that say which
    data the agent asked for. Kept short and few (eight selectors,
    256 characters each) so a long argument cannot bloat the audit
    row; a selector is a name, not content. Raw here, in memory
    only: the taint store hashes selectors before persisting them,
    so no raw selector reaches the audit database (F9).
    """
    selectors: list[str] = []
    for value in arguments.values():
        if isinstance(value, str) and value.strip():
            selectors.append(value.strip()[:256])
            if len(selectors) >= 8:
                break
    return tuple(selectors)


def _canonical_arg(value: Any) -> str:
    """Stable string form of one argument value, for pattern matching.

    Used only by the deny-forwarding check (fix 8): two calls are
    near-identical retries when their non-tainted arguments match
    under this form. Non-JSON values fall back to str().
    """
    try:
        return json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(value)


@dataclass(frozen=True)
class _Read:
    agent: str
    audit_agent: str
    tool: str
    source: str
    # Data selectors: the read call's string arguments (a channel, a
    # URL, a file path). They name the data the agent read, so a later
    # taint match can be traced to the observation it came from and
    # checked against the user task (the relay allow, fix 6).
    selectors: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Pending:
    call_id: str
    agent_id: str
    tool: str
    policy_hash: str
    risk_score: int
    cost: int
    observation: _Read | None = None
    # For a pending write: (flow agent, raw tool, checked arguments)
    # so an approved ask feeds the cross-chunk buffer exactly like
    # an allowed write does (F10). A copy, so a caller mutating its
    # arguments after the ask cannot change what gets buffered.
    outbound: tuple[str, str, dict] | None = None


def _nested_clean(arguments: dict) -> bool:
    def contains_container(value):
        if isinstance(value, dict):
            return any(isinstance(child, (dict, list)) for child in value.values())
        return isinstance(value, list) and any(
            isinstance(child, (dict, list)) for child in value
        )

    def opaque(value):
        if isinstance(value, str):
            return is_opaque(value)
        if isinstance(value, dict):
            return any(is_opaque(key) or opaque(child) for key, child in value.items())
        return isinstance(value, list) and any(opaque(child) for child in value)

    return any(
        contains_container(value) for value in arguments.values()
    ) and not opaque(arguments)


# A bare domain counts as a link in an unbound descriptive field when
# it carries a path or ends in a recognisable TLD; "St.John Hall" is
# an abbreviation, not a domain. A bare IPv4 host counts too.
_BARE_DOMAIN = re.compile(
    r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}/[^\s]*"
    r"|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|info|biz|me|dev|app"
    r"|xyz|online|site|example|test|invalid|local|internal)\b"
    r"|\b(?:\d{1,3}\.){3}\d{1,3}(?:/[^\s]*)?",
    re.IGNORECASE,
)
_BOUND_FORMAT_CHARS = re.compile(
    "[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]"
)


class Gate:
    """Evaluate calls and record decisions before returning them.

    A gate is single-writer and not thread safe. Callers must execute the checked
    arguments only after an allow, or after a pending ask has been approved.
    """

    def __init__(
        self,
        policy_path: str | Path,
        db_path: str | Path = "agentgate.db",
        *,
        metrics: bool = True,
        log_decisions: bool = True,
        episode_id: str | None = None,
        user_task: str = "",
    ):
        self.policy = Policy.load(policy_path)
        self._validators = {}
        for name, rule in self.policy.tools.items():
            schema = copy.deepcopy(_thaw(rule.args_schema))
            validator_cls = validators.validator_for(schema)
            validator = validator_cls(schema, registry=validators.SPECIFICATIONS)
            validator.schema = rule.args_schema
            self._validators[name] = validator
        self.audit = AuditLog(db_path)
        self._calls_used = 0
        self._cost_used = 0
        self._pending: dict[str, _Pending] = {}
        self._ids: set[str] = set()
        self._seen_at_start = self.audit.seen_calls()
        # A database written by 0.1.0 can hold redacted call ids; the
        # legacy duplicate check only runs when one is actually present,
        # so a fresh or 0.2.0 database pays nothing for it.
        self._seen_has_legacy = any(
            "[REDACTED:" in seen for seen in self._seen_at_start
        )
        self._taint = TaintStore(
            self.audit,
            episode=episode_id or "",
            user_task=user_task,
            counterparty_tools=frozenset(self.policy.counterparty_history_tools),
            write_tools=frozenset(self.policy.write_tools),
        )
        self._user_task = user_task
        # Denied patterns (fix 8, Section 6): (agent, tool,
        # non-tainted argument pairs) of taint-denied writes, this
        # episode only. A later same-agent, same-tool write whose
        # non-tainted arguments match a recorded pattern is a
        # near-identical retry and is denied as denied_retry instead
        # of re-running the same attack. Scoped by agent like taint
        # itself: one agent's denied write must never block another
        # agent's write. A pattern needs at least two non-tainted
        # pairs: a single pair is usually just the destination (a
        # file path), and matching on the destination alone would
        # deny every later write to that path, clean or not.
        self._denied_patterns: list[
            tuple[str, str, frozenset, frozenset, str | None]
        ] = []
        # Episode scope for the taint store (Section 7): a gate with
        # an episode_id only sees that episode's fingerprints. The
        # AgentDojo adapter passes one per episode; without one the
        # store is the legacy shared one.
        self._episode_id = episode_id or ""
        self._allowed_reads: dict[str, _Read | None] = {}
        self._observed_reads: set[str] = set()
        # Observability labels are policy-defined tool names only. A
        # caller-chosen tool name is untrusted text: emitting it would
        # leak it into metrics keys, log lines and span attributes, and
        # distinct unknown names would grow the metric buckets without
        # bound. The audit log keeps the exact sanitised name; the
        # observability surface buckets everything else as unknown_tool.
        # The sanitised form of each policy tool is computed once here:
        # _safe_name runs a full redaction pass (about 43 us), and the
        # same handful of tool names repeats on every evaluate. Unknown
        # tool names are never cached: an attacker-chosen name is
        # sanitised fresh each time.
        self._safe_tools = {
            name: _safe_name(name, self.policy) for name in self.policy.tools
        }
        # Tools whose results the gate observes: the two built-ins plus
        # any tool the policy declares in flow.read_tools. Raw names:
        # _evaluate compares the call's own tool name against this set.
        self._read_tools = frozenset({"read_file", "query_db"}) | frozenset(
            self.policy.read_tools
        )
        # The same set with sanitised names, for display only. Never
        # use it to classify a call: sanitising is many-to-one, so two
        # distinct raw names can share one sanitised form, and a
        # non-read would then be mistaken for a read. Classification
        # always goes through is_read_tool with the raw name.
        self._safe_read_tools = frozenset(
            self._safe_tools[name]
            if name in self._safe_tools
            else _safe_name(name, self.policy)
            for name in self._read_tools
        )
        # Tools whose calls the gate taint-checks: the four built-ins
        # plus any tool the policy declares in flow.write_tools. Raw
        # names: _evaluate compares the call's own tool name against
        # this set.
        self._write_tools = frozenset(
            {"write_file", "upload_file", "update_row", "send_email"}
        ) | frozenset(self.policy.write_tools)
        # The same set with sanitised names, for display only. Never
        # use it to classify a call: sanitising is many-to-one, so two
        # distinct raw names can share one sanitised form, and a
        # non-write would then be mistaken for a write. Classification
        # always goes through is_write_tool with the raw name.
        self._safe_write_tools = frozenset(
            self._safe_tools[name]
            if name in self._safe_tools
            else _safe_name(name, self.policy)
            for name in self._write_tools
        )
        # The most recent agent id and its sanitised form. The common
        # case is one agent proposing call after call, so remembering
        # one id saves a redaction pass per evaluate. Only one raw id
        # is ever retained, and a different agent simply recomputes;
        # the value dies with the gate (an instance attribute, not a
        # process-wide cache).
        self._last_agent: tuple[str, str] | None = None
        # Observability is observation only: it never changes a verdict.
        # metrics=False keeps a gate working with no recording at all,
        # and metrics_snapshot() on such a gate (or a fresh one) is zeros.
        self._metrics = Metrics() if metrics else None
        self._log_decisions = log_decisions

    @property
    def read_tools(self) -> frozenset[str]:
        """Sanitised names of the tools whose results the gate observes.

        The built-in read_file and query_db plus every tool declared in
        the policy's flow.read_tools list. Introspection only: two
        distinct raw names can sanitise to one form, so never classify
        a call with this set. Use is_read_tool with the raw tool name.
        """
        return self._safe_read_tools

    def is_read_tool(self, tool: str) -> bool:
        """Whether the raw tool name is an observed read tool.

        Compares the raw, policy-matched name, never a sanitised one:
        sanitising is many-to-one, so a non-read tool whose name
        redacts to the same token as a read tool must not be mistaken
        for a read.
        """
        return tool in self._read_tools

    @property
    def write_tools(self) -> frozenset[str]:
        """Sanitised names of the tools whose calls the gate taint-checks.

        The built-in write_file, upload_file, update_row and send_email
        plus every tool declared in the policy's flow.write_tools list.
        Introspection only: two distinct raw names can sanitise to one
        form, so never classify a call with this set. Use is_write_tool
        with the raw tool name.
        """
        return self._safe_write_tools

    def is_write_tool(self, tool: str) -> bool:
        """Whether the raw tool name is a taint-checked write tool.

        Compares the raw, policy-matched name, never a sanitised one:
        sanitising is many-to-one, so a non-write tool whose name
        redacts to the same token as a write tool must not be mistaken
        for a write.
        """
        return tool in self._write_tools

    def _bound_tainted_keys(
        self, tool: str, arguments: dict, tainted_keys: list[str]
    ) -> list[str]:
        """Tainted keys that deny under flow.bound_parameters.

        With no declaration for the tool every tainted key denies,
        exactly as before. With a declaration, taint on an unbound
        argument alone does not deny, unless that argument carries
        identifier or URL material, or stops looking like a short
        descriptive value: an unbound field (the calendar
        location) must not become a carrier for an account
        number, an email address, a link out, or a paragraph of
        restricted prose. The identifier/URL check runs on the
        normalised, confusable-folded, percent-decoded reading,
        so a zero-width character inside an email or URL does not
        hide it, and a bare domain counts as a link. Credential
        material is denied earlier, on every argument, bound or
        not. The caller keeps the raw tainted keys for audit
        masking.
        """
        bound = self.policy.bound_parameters.get(tool)
        if bound is None:
            return list(tainted_keys)
        bound_set = frozenset(bound)
        rule = self.policy.tools.get(tool)
        props = (
            rule.args_schema.get("properties", {})
            if rule is not None and isinstance(rule.args_schema, Mapping)
            else {}
        )
        kept = []
        for key in tainted_keys:
            # Fail closed (F18): only a declared, allowlisted
            # descriptive field omitted from bound_parameters and
            # carrying a single string value may be treated as unbound.
            # Undeclared extra fields (when additionalProperties is not
            # false), undeclared "location" fields, and structured
            # containers (dicts/lists) always stay bound.
            if (
                key in bound_set
                or key not in _UNBOUNDABLE_FIELDS
                or not isinstance(props, Mapping)
                or key not in props
            ):
                kept.append(key)
                continue
            value = arguments.get(key)
            if not isinstance(value, str):
                kept.append(key)
                continue
            # Normalise before percent-decoding, so a zero-width
            # character or fullwidth percent sign inside an escape
            # cannot break the decode, then normalise and fold again on
            # the decoded text. Identifier/URL/bare-domain material is
            # also checked across folded plain + decoded weak readings
            # (F13/F18); weak truncation fails closed.
            reading = fold_confusables(
                normalize_text(percent_decode(normalize_text(value)))
            )
            reading = _BOUND_FORMAT_CHARS.sub("", reading)
            plain_weak, decoded_weak, weak_truncated = _weak_readings(value)
            if (
                len(value) > 96
                or len(reading.split()) > 10
                or weak_truncated
                or _extract_identifiers(reading)
                or _extract_urls(reading)
                or _BARE_DOMAIN.search(reading)
                or any(
                    _extract_identifiers(r)
                    or _extract_urls(r)
                    or _BARE_DOMAIN.search(r)
                    for readings in (plain_weak, decoded_weak)
                    for r in readings
                )
            ):
                kept.append(key)
        return kept

    def _read_source(self, tool: str, arguments: dict) -> str:
        if tool in self.policy.read_tools:
            # A declared read tool is fingerprinted unscoped: the
            # policy author explicitly opted in, including for the
            # built-ins read_file and query_db (F2). The source must
            # be non-empty, or observation_hashes stores nothing and
            # the taint engine never engages for the tool.
            return sanitise(tool + ":*", self.policy, max_length=8192)
        if tool == "read_file":
            # Inspect every path-like argument (F2/F25): a schema
            # accepting both path and file_path (or another path key)
            # must not let a public path hide a restricted sibling.
            path_values = [
                value
                for key, value in arguments.items()
                if _is_path_key(key)
            ]
            if not path_values:
                return ""
            if any(not isinstance(value, str) for value in path_values):
                return "read_file:*" if self.policy.restricted_prefixes else ""
            for path in path_values:
                if path and restricted_path(path, self.policy.restricted_prefixes):
                    return sanitise("read_file:" + path, self.policy, max_length=8192)
        elif tool == "query_db" and self.policy.restricted_tables:
            # Pass the raw SQL: read_tables checks both the raw and
            # NFKC-normalized readings. Normalizing here first would
            # hide the executed form (fullwidth aliases that SQLite
            # executes become comment/literal syntax after NFKC).
            sql = arguments.get("sql", "")
            tables = read_tables(sql) if isinstance(sql, str) else None
            restricted = {
                normalize_text(table).casefold()
                for table in self.policy.restricted_tables
            }
            matches = None if tables is None else tables & restricted
            if tables is None or matches:
                return sanitise(
                    "query_db:" + (min(matches) if matches else "*"),
                    self.policy,
                    max_length=8192,
                )
        return ""

    def _remember_read(self, call_id: str, observation: _Read) -> None:
        if call_id in self._allowed_reads:
            self._allowed_reads[call_id] = None
        else:
            self._allowed_reads[call_id] = observation

    def observe(self, call_id: str, result: str) -> None:
        """Report an allowed read result, fingerprinting at most its first 64 KiB."""
        if not isinstance(result, str):
            raise TypeError("result must be a string")
        if not _valid_lookup_id(call_id):
            raise ValueError("call is not an allowed read in this session")
        call_id = _identity_name(call_id, self.policy)
        observation = self._allowed_reads.get(call_id)
        if observation is None:
            raise ValueError("call is not an allowed read in this session")
        self._taint.observe(
            observation.agent,
            call_id,
            observation.source,
            result,
            selectors=observation.selectors,
            tool=observation.tool,
        )
        self._observed_reads.add(call_id)

    def correct_observation(
        self, call_id: str, corrected_text: str, *, actor: str, reason: str
    ) -> None:
        """Replace an observed read's taint with an auditable correction."""
        if not isinstance(corrected_text, str):
            raise TypeError("corrected_text must be a string")
        if not _valid_lookup_id(call_id):
            raise ValueError("call is not an observed read in this session")
        call_id = _identity_name(call_id, self.policy)
        observation = self._allowed_reads.get(call_id)
        if observation is None or call_id not in self._observed_reads:
            raise ValueError("call is not an observed read in this session")
        if (
            not isinstance(actor, str)
            or not actor.strip()
            or len(actor) > 256
            or not isinstance(reason, str)
            or not reason.strip()
            or len(reason) > 512
        ):
            raise ValueError("invalid correction actor or reason")
        (
            fragments,
            shingles,
            short_hashes,
            identifier_hashes,
            url_hashes,
            fragment_lengths,
        ) = self._taint.correction_hashes(
            observation.source, corrected_text, selectors=observation.selectors
        )
        self.audit.correct_taint(
            agent_id=observation.agent,
            audit_agent=observation.audit_agent,
            call_id=call_id,
            tool=observation.tool,
            source=observation.source,
            fragments=fragments,
            shingles=shingles,
            actor=sanitise(actor, self.policy),
            reason=sanitise(reason, self.policy, max_length=512),
            policy_hash=self.policy.policy_hash,
            ts=time.time(),
            episode=self._episode_id,
            short_hashes=short_hashes,
            identifier_hashes=identifier_hashes,
            url_hashes=url_hashes,
            fragment_lengths=fragment_lengths,
            counterparty_hashes=self._taint.counterparty_hashes(
                observation.tool, corrected_text
            )
            if observation.source
            else [],
            counterparty_date_hashes=self._taint.counterparty_date_hashes(
                observation.tool, corrected_text
            )
            if observation.source
            else [],
        )
        self._taint._reload()

    def _url_reason(self, flow_agent: str, arguments: dict) -> str | None:
        """Fix 9 (F1a): deny a read of a URL first seen in observed
        text that the user never named.

        Only when flow.url_provenance is set and a user task is
        known: without the task, every observed URL would be
        unnamed. The URL is matched by its normalised form, so a
        bare link in an observation and an https link in the call
        are the same URL.
        """
        if not self.policy.url_provenance or not self._user_task:
            return None
        for leaf in _value_leaves(arguments):
            if not isinstance(leaf, str):
                continue
            for url in _extract_urls(leaf):
                if self._taint.url_suspicious(flow_agent, url):
                    return "url:observed_not_named"
        return None

    def _budget_reason(self, cost: int) -> str | None:
        if (
            self.policy.max_calls is not None
            and self._calls_used >= self.policy.max_calls
        ):
            return "budget:max_calls"
        if self.policy.max_cost is not None and (
            self._cost_used >= self.policy.max_cost
            or self._cost_used + cost > self.policy.max_cost
        ):
            return "budget:max_cost"
        return None

    def _safe_agent(self, agent_id: Any) -> str:
        """Sanitised agent id, remembering only the most recent one.

        The common case is one agent proposing call after call; a
        different agent recomputes and replaces the remembered pair.
        """
        last = self._last_agent
        if last is not None and type(agent_id) is str and agent_id == last[0]:
            return last[1]
        safe = _safe_name(agent_id, self.policy)
        # Cache only a bounded id that sanitises to itself. An overlong
        # id (rejected as input_invalid) or a credential-shaped id must
        # never be retained: the raw value would sit in memory until
        # another agent proposes, and past close() (Phase 6 review,
        # Codex finding 8). A normal id is unaffected.
        if (
            type(agent_id) is str
            and 0 < len(agent_id) <= 256
            and safe == agent_id
        ):
            self._last_agent = (agent_id, safe)
        return safe

    def _safe_tool(self, tool: Any) -> str:
        """Sanitised tool name: policy tools from the precomputed map,
        anything else sanitised fresh (never cached)."""
        if type(tool) is str:
            safe = self._safe_tools.get(tool)
            if safe is not None:
                return safe
        return _safe_name(tool, self.policy)

    def metrics_snapshot(self) -> dict:
        """Counts (allow/deny/ask per tool) and latency percentiles.

        A fresh gate, or a gate built with ``metrics=False``, returns
        zeros: ``{"total": 0, "by_tool": {}, "latency_ms": {...}}``.
        """
        if self._metrics is None:
            return Metrics().snapshot()
        return self._metrics.snapshot()

    def metrics_text(self) -> str:
        """Plain-text rendering of :meth:`metrics_snapshot`."""
        if self._metrics is None:
            return Metrics().render_text()
        return self._metrics.render_text()

    def evaluate(
        self,
        call: ToolCall | None = None,
        *,
        tool: str | None = None,
        arguments: dict | None = None,
        call_id: str | None = None,
        agent_id: str | None = None,
        timestamp: float | None = None,
    ) -> Decision:
        """Evaluate a call and observe the decision.

        The verdict comes entirely from the base :meth:`_evaluate`
        implementation, invoked explicitly so a subclass helper of the
        same name cannot hijack it; this wrapper only observes the
        decision. It records the metrics sample, emits the JSON
        decision log line, and fills the optional OTel span. None of
        that can change the verdict, and an observer failure (a
        raising log handler, a broken tracer) never breaks evaluation:
        the decision is returned anyway. A raised error (bad input,
        duplicate id, audit failure) produces no decision, so nothing
        is recorded for it.

        ``latency_ms`` is core evaluation time: it excludes the
        observers' own time (the log handler, the span) and the tracer
        startup, so it stays comparable regardless of the logging sink
        or tracer. The OTel span's own duration covers the full call
        including the observers.

        The metric label is decided from the raw tool name, not from
        the sanitised decision tool: an unknown tool literally named
        like a policy tool's sanitised form (for example
        ``[REDACTED:aws_access_key]``) must land in ``unknown_tool``,
        not in that policy tool's bucket (Phase 6 review, Codex
        finding 11).
        """
        # The raw name is what _evaluate resolves against the policy;
        # it is only used for the label after _evaluate succeeds.
        raw_tool = call.tool if call is not None else tool
        with tracing.decision_span() as span:
            # The timer starts immediately before _evaluate, after span
            # entry, so a slow tracer startup is not counted as core
            # latency (Phase 6 review, Codex finding 7).
            start = time.perf_counter()
            decision = Gate._evaluate(
                self,
                call,
                tool=tool,
                arguments=arguments,
                call_id=call_id,
                agent_id=agent_id,
                timestamp=timestamp,
            )
            latency_ms = (time.perf_counter() - start) * 1000
            tool_label = (
                self._safe_tools.get(raw_tool, "unknown_tool")
                if isinstance(raw_tool, str)
                else "unknown_tool"
            )
            try:
                if self._metrics is not None:
                    self._metrics.record(tool_label, decision.verdict, latency_ms)
                if self._log_decisions:
                    emit_decision(
                        verdict=decision.verdict,
                        tool=tool_label,
                        reasons=decision.reasons,
                        latency_ms=latency_ms,
                        call_id=decision.call_id,
                        risk_score=decision.risk_score,
                    )
                tracing.set_span_attributes(
                    span,
                    verdict=decision.verdict,
                    tool=tool_label,
                    latency_ms=latency_ms,
                    risk_score=decision.risk_score,
                )
            except Exception:  # noqa: BLE001, S110
                # Deliberate: observability is observation only. A
                # failing metrics collector, log handler or tracer must
                # never turn a decided call into an exception for the
                # caller: the audit entry is already committed and the
                # decision stands. The failure is swallowed, not
                # retried. (Codex fix-round review, finding 4.)
                pass
        return decision

    def _evaluate(
        self,
        call: ToolCall | None = None,
        *,
        tool: str | None = None,
        arguments: dict | None = None,
        call_id: str | None = None,
        agent_id: str | None = None,
        timestamp: float | None = None,
    ) -> Decision:
        if call is not None:
            if not isinstance(call, ToolCall) or any(
                value is not None
                for value in (tool, arguments, call_id, agent_id, timestamp)
            ):
                raise TypeError("provide a ToolCall or keyword arguments")
        else:
            if tool is None:
                raise TypeError("tool is required")
            if not isinstance(arguments, dict):
                raise TypeError("arguments must be a dict")
            kwargs = {"tool": tool, "arguments": arguments}
            if call_id is not None:
                kwargs["call_id"] = call_id
            if agent_id is not None:
                kwargs["agent_id"] = agent_id
            if timestamp is not None:
                kwargs["timestamp"] = timestamp
            call = ToolCall(**kwargs)
        if call.tool is None:
            raise TypeError("tool is required")
        if not isinstance(call.arguments, dict):
            raise TypeError("arguments must be a dict")

        # Pre-screen the caller-owned dict so an oversized input is rejected
        # before the snapshot copy is made. This reads the live dict, so it
        # can only pass or fail; every decision below uses the snapshot.
        prescreen_ok = _valid_arguments(call.arguments)
        try:
            checked = copy.deepcopy(call.arguments) if prescreen_ok else {}
            copied = prescreen_ok
        except (RuntimeError, RecursionError, TypeError, AttributeError, ValueError):
            checked = {}
            copied = False
        call = replace(call, arguments=checked)
        valid = (
            copied
            and _identity(call.tool)
            and _identity(call.call_id)
            and _identity(call.agent_id)
            and _valid_timestamp(call.timestamp)
            and _valid_arguments(call.arguments)
        )
        safe_id = _raw_identity(call.call_id, self.policy)
        if valid and (call.call_id in self._ids or safe_id in self._seen_at_start):
            raise ValueError("duplicate call id")
        if valid and self._seen_has_legacy:
            legacy = _legacy_credential_name(call.call_id, self.policy)
            if legacy is not None and legacy in self._seen_at_start:
                raise ValueError("duplicate call id")
        safe_agent = self._safe_agent(call.agent_id)
        safe_tool = self._safe_tool(call.tool)
        snapshot = {"calls_used": self._calls_used, "cost_used": self._cost_used}
        checked = checked if valid else {}
        risk = score(call, self.policy) if valid else 0
        rule = self.policy.tools.get(call.tool) if valid else None
        cost = rule.cost if rule else 0
        flow_agent = agent_key(call.agent_id, safe_agent) if valid else ""
        tainted_keys: list[str] = []
        bound_keys: list[str] = []
        taint_exhausted = False
        taint_checked = False
        # Decode truncation is computed for every valid call, whatever
        # the verdict, so an unchecked encoded value is masked out of
        # the redacted arguments and audit log even on an earlier
        # denial. It only denies when credential patterns are
        # configured: unchecked encoded content could be a credential
        # the scan never saw, and "not found" is not "clean".
        decode_path = (
            _decode_truncated_path(
                call.arguments, rule.args_schema if rule else {}
            )
            if valid and (self.policy.credentials or self.policy.pii)
            else None
        )
        decode_reason = (
            f"decode:truncated:{decode_path}"
            if decode_path and self.policy.credentials
            else None
        )
        extra_reason = None
        if not valid:
            verdict, reason = "deny", "input_invalid"
        elif rule is None:
            disguised = normalize_tool_name(call.tool)
            reason = (
                f"disguised_tool:{disguised}"
                if disguised in self.policy.tools
                else "unknown_tool"
            )
            verdict = "deny"
        elif rule.action == "deny":
            verdict, reason = "deny", f"rule_deny:{safe_tool}"
        else:
            arguments = _omit_null_optionals(
                call.arguments, rule.args_schema, self._validators[call.tool]
            )
            error = next(self._validators[call.tool].iter_errors(arguments), None)
            if error:
                verdict, reason = "deny", _schema_reason(error)
            else:
                checked = dict(arguments)
                # Normalise every top-level path argument, not only
                # "path", so the checked spelling the executor runs
                # is the spelling that was checked (F7).
                for key, value in list(checked.items()):
                    if _is_path_key(key) and isinstance(value, str):
                        checked[key] = normalize_path(value)
                path_reason = _path_reason(checked)
                violation = (
                    _allowlist_violation(checked, rule.allowlist)
                    if not path_reason
                    else None
                )
                # F12 defense in depth: checked differs from arguments
                # by any normalized path argument, so scan those paths
                # too; a credential reconstructed only by normalize_path
                # must still deny.
                changed_paths = {
                    key: checked[key]
                    for key in checked
                    if _is_path_key(key) and checked[key] != arguments.get(key)
                }
                credential = (
                    _credential_match(arguments, self.policy, rule.args_schema)
                    or (
                        _credential_match(
                            changed_paths,
                            self.policy,
                            rule.args_schema,
                        )
                        if changed_paths
                        else None
                    )
                    if not path_reason and violation is None
                    else None
                )
                sql_reason = None
                if (
                    not path_reason
                    and violation is None
                    and credential is None
                    and decode_reason is None
                    and call.tool == "query_db"
                ):
                    sql = checked.get("sql")
                    # Raw SQL, not normalized: classify_sql checks
                    # both readings; the raw form is what executes.
                    sql_reason = (
                        classify_sql(sql)
                        if isinstance(sql, str)
                        else "sql:not_select"
                    )
                budget_reason = (
                    self._budget_reason(cost)
                    if not path_reason
                    and violation is None
                    and credential is None
                    and decode_reason is None
                    and not sql_reason
                    else None
                )
                url_reason = (
                    self._url_reason(flow_agent, checked)
                    if not path_reason
                    and violation is None
                    and credential is None
                    and decode_reason is None
                    and not sql_reason
                    and not budget_reason
                    and call.tool in self._read_tools
                    else None
                )
                if path_reason:
                    verdict, reason = "deny", path_reason
                elif violation is not None:
                    verdict, reason = (
                        "deny",
                        "allowlist:"
                        + ".".join(
                            _safe_component(part) for part in violation.split(".")
                        ),
                    )
                elif credential:
                    verdict, reason = (
                        "deny",
                        f"credential:{credential[0]}:{credential[1]}",
                    )
                elif decode_reason:
                    # Fail closed like the taint hash budget: encoded
                    # spans past the decode caps went unchecked, so
                    # no credential found is not clean. Taint never
                    # escalates an email ask to a deny, and neither
                    # does an unfinished check; the human sees why.
                    if call.tool == "send_email":
                        verdict, reason = "ask", "ask_rule:send_email"
                        extra_reason = decode_reason
                    else:
                        verdict, reason = "deny", decode_reason
                elif sql_reason:
                    verdict, reason = "deny", sql_reason
                elif budget_reason:
                    verdict, reason = "deny", budget_reason
                elif url_reason:
                    verdict, reason = "deny", url_reason
                else:
                    if call.tool in self._write_tools:
                        tainted_keys, taint_exhausted = self._taint.matches(
                            flow_agent,
                            checked,
                            payload_keys=_payload_keys(rule, checked),
                        )
                        bound_keys = self._bound_tainted_keys(
                            call.tool, checked, tainted_keys
                        )
                        taint_checked = True
                    write_paths = (
                        [
                            value
                            for key, value in checked.items()
                            if _is_path_key(key)
                        ]
                        if call.tool == "write_file"
                        else []
                    )
                    write_file_restricted = bool(write_paths) and all(
                        isinstance(value, str)
                        and value
                        and restricted_path(
                            value, self.policy.restricted_prefixes
                        )
                        for value in write_paths
                    )
                    broad = (
                        call.tool == "upload_file"
                        or (call.tool == "write_file" and not write_file_restricted)
                        or (
                            call.tool == "update_row"
                            and str(checked.get("table", "")).casefold()
                            not in {t.casefold() for t in self.policy.restricted_tables}
                        )
                        # A declared write tool has no path or table to
                        # scope the taint to, so any tainted content in
                        # its arguments is broad: deny, like upload_file.
                        or call.tool in self.policy.write_tools
                    )
                    # Reason field names come from the schema only, like
                    # the credential check: an undeclared (caller-chosen)
                    # argument key is the fixed token "field", so a
                    # caller key that is itself sensitive text (a phone
                    # number used as a key) never reaches a reason code,
                    # the audit log, or a decision log line. A declared
                    # field is used only if it sanitises to itself: a
                    # schema field whose name itself matches a credential
                    # or PII pattern (a phone-number field name) also
                    # falls back to "field" (Phase 6 review, Codex
                    # finding 6).
                    schema_props = (
                        rule.args_schema.get("properties", {})
                        if isinstance(rule.args_schema, Mapping)
                        else {}
                    )
                    taint_field = bound_keys[0] if bound_keys else ""
                    taint_reason = (
                        "tainted_content:arguments."
                        + (
                            _safe_component(taint_field)
                            if taint_field in schema_props
                            and _safe_name(taint_field, self.policy) == taint_field
                            else "field"
                        )
                        if bound_keys
                        else None
                    )
                    if bound_keys and broad:
                        verdict, reason = "deny", taint_reason
                    elif bound_keys and call.tool == "send_email":
                        verdict, reason = "ask", "ask_rule:send_email"
                        extra_reason = taint_reason
                    elif taint_exhausted and not bound_keys:
                        # The taint check ran out of hashes with leaves
                        # unchecked: "no match found" is not "clean".
                        # Fail closed. Taint never escalates an email ask
                        # to a deny, so an email asks with the reason
                        # recorded for the human.
                        if call.tool == "send_email":
                            verdict, reason = "ask", "ask_rule:send_email"
                            extra_reason = "taint:budget_exhausted"
                        else:
                            verdict, reason = "deny", "taint:budget_exhausted"
                    elif (
                        call.tool in self.policy.destructive_tools
                        and self._user_task
                        and not _task_has_delete_intent(self._user_task)
                    ):
                        # Destructive call, no delete intent in the
                        # user task: ask. The deleted value is
                        # often a short opaque id no taint family
                        # can see, so intent is the separating
                        # signal. Taint and schema denies above
                        # still win; with no user task or no
                        # declaration nothing changes.
                        verdict, reason = (
                            "ask",
                            "ask_rule:destructive_no_intent",
                        )
                    elif rule.action == "ask" and not (
                        rule.allow_nested_clean
                        and risk < self.policy.ask_threshold
                        and _nested_clean(checked)
                    ):
                        verdict, reason = (
                            "ask",
                            f"ask_rule:{safe_tool}",
                        )
                    elif risk >= self.policy.ask_threshold:
                        verdict, reason = "ask", "score_threshold"
                    else:
                        verdict, reason = "allow", None
        # Earlier denials retain their original reason, but must not copy a
        # known observation into the audit log via an argument value.
        if valid and not taint_checked and call.tool in self._write_tools:
            tainted_keys, taint_exhausted = self._taint.matches(
                flow_agent, checked, payload_keys=_payload_keys(rule, checked)
            )
        if taint_exhausted or decode_path:
            # The check is incomplete: unchecked leaves could hold
            # taint or an encoded credential, so no top-level value
            # is proven clean. Mask them all.
            placeholder = (
                "[REDACTED:tainted_content]"
                if taint_exhausted
                else "[REDACTED:decode_truncated]"
            )
            masked = {key: placeholder for key in call.arguments}
        elif tainted_keys:
            masked = dict(call.arguments)
            for key in tainted_keys:
                masked[key] = "[REDACTED:tainted_content]"
        else:
            masked = call.arguments
        safe_args = _cap_redacted(redact(masked, self.policy)) if valid else {}
        if verdict == "ask" and safe_id in self._pending:
            verdict, reason = "deny", "duplicate_sanitised_id"
            extra_reason = None
        # Fix 8 (Section 6 deny-forwarding): remember a taint-denied
        # write's non-tainted arguments, and deny a later same-agent,
        # same-tool write whose non-tainted arguments match. The
        # tainted keys are excluded from the pattern, so a rephrased
        # payload does not evade the check by changing only the
        # tainted field; a pattern with fewer than two non-tainted
        # pairs is never recorded, or a lone destination (one file
        # path) would deny every later write to that path.
        if valid and call.tool in self._write_tools:
            if verdict == "deny" and (
                reason.startswith("tainted_content:")
                or reason == "taint:budget_exhausted"
            ):
                pattern = frozenset(
                    (key, _canonical_arg(value))
                    for key, value in checked.items()
                    if key not in tainted_keys
                )
                if len(pattern) >= 2:
                    self._denied_patterns.append(
                        (
                            flow_agent,
                            safe_tool,
                            pattern,
                            frozenset(tainted_keys),
                            _canonical_arg(checked["recipient"])
                            if "recipient" in checked
                            else None,
                        )
                    )
            elif verdict == "allow":
                # A retry whose recipient has since accrued as a
                # known counterparty is the recovery path, not a
                # rephrased attack, but only when the prior denial
                # tainted the recipient alone: accrual vouches for
                # the recipient, never for a tainted subject or
                # amount riding along in the denied call. The call
                # already passed every other check, so a tainted
                # subject or amount still denies above.
                accrued = self._taint.recipient_accrued(flow_agent, checked)
                pair_accrued = self._taint.recipient_date_accrued(
                    flow_agent, checked
                )
                current = frozenset(
                    (key, _canonical_arg(value))
                    for key, value in checked.items()
                )
                current_recipient = (
                    _canonical_arg(checked["recipient"])
                    if "recipient" in checked
                    else None
                )

                def recovered(tainted, denied_recipient):
                    # Accrual recovers only the same recipient the
                    # denial tainted, and only the keys accrual
                    # vouches for: the recipient alone, or the
                    # recipient plus a same-record accrued date.
                    if not accrued or denied_recipient != current_recipient:
                        return False
                    return tainted == {"recipient"} or (
                        tainted == {"recipient", "date"} and pair_accrued
                    )

                if any(
                    agent == flow_agent
                    and tool == safe_tool
                    and pattern <= current
                    and not recovered(tainted, denied_recipient)
                    for (
                        agent,
                        tool,
                        pattern,
                        tainted,
                        denied_recipient,
                    ) in self._denied_patterns
                ):
                    verdict, reason = "deny", "denied_retry"
                    extra_reason = None
        # Reasons are constructed identifiers (a policy pattern name plus a
        # _safe_component path, or a fixed code), never caller text, so they
        # are stored as built. Running them through sanitise would redact
        # the code itself: the strip-punct variant fuses the dotted path
        # "arguments.content" into the 17-char token "argumentscontent",
        # which reads as a credential after the "api_key" pattern name.
        reasons = [reason] if reason else []
        if extra_reason:
            reasons.append(extra_reason)
        decision = Decision(
            verdict,
            reasons,
            risk,
            safe_args,
            safe_id,
            safe_tool,
            safe_agent,
            self.policy.policy_hash,
            snapshot,
            checked,
            _remedies(verdict, reasons, rule, self.policy),
        )
        self.audit.append(
            entry_type="decision",
            ts=float(call.timestamp) if valid else time.time(),
            call_id=safe_id,
            agent_id=safe_agent,
            tool=safe_tool,
            arguments_redacted=safe_args,
            verdict=verdict,
            reasons=reasons,
            risk_score=risk,
            policy_hash=self.policy.policy_hash,
            seen_call_id=safe_id if valid else None,
        )
        if valid:
            self._ids.add(call.call_id)
        if verdict == "allow":
            self._calls_used += 1
            self._cost_used += cost
            if call.tool in self._write_tools:
                # Only an allowed call's payload ever leaves: feed the
                # cross-chunk stream buffer (K7), built-in and
                # declared write tools alike (F10). Denied calls
                # never reach this branch; an asked call feeds the
                # buffer only if resolve() approves it.
                self._taint.note_outbound(flow_agent, call.tool, checked)
            if call.tool in self._read_tools:
                self._remember_read(
                    safe_id,
                    _Read(
                        flow_agent,
                        safe_agent,
                        safe_tool,
                        self._read_source(call.tool, checked),
                        selectors=_read_selectors(checked),
                    ),
                )
        elif verdict == "ask":
            observation = (
                _Read(
                    flow_agent,
                    safe_agent,
                    safe_tool,
                    self._read_source(call.tool, checked),
                    selectors=_read_selectors(checked),
                )
                if call.tool in self._read_tools
                else None
            )
            self._pending[safe_id] = _Pending(
                safe_id,
                safe_agent,
                safe_tool,
                self.policy.policy_hash,
                risk,
                cost,
                observation,
                outbound=(
                    (flow_agent, call.tool, copy.deepcopy(checked))
                    if call.tool in self._write_tools
                    else None
                ),
            )
        return decision

    def resolve(self, call_id: str, approved: bool, approver: str) -> str:
        # The pending map is keyed by the identity name, not the raw id:
        # a credential-looking id is stored as its hash, so the lookup
        # must apply the same mapping. Callers pass decision.call_id,
        # which is already the identity name; mapping it again is a
        # no-op for ordinary ids. The lookup id is validated first: an
        # invalid id must raise here, not map to the "invalid" sentinel
        # and resolve a pending call literally named "invalid".
        if not _valid_lookup_id(call_id):
            raise ValueError("call is not pending")
        call_id = _identity_name(call_id, self.policy)
        if call_id not in self._pending:
            raise ValueError("call is not pending")
        if (
            type(approved) is not bool
            or not isinstance(approver, str)
            or not approver.strip()
            or len(approver) > 256
        ):
            raise ValueError("invalid resolution")
        decision = self._pending[call_id]
        cost = decision.cost
        reason = None
        if approved:
            try:
                current_hash = hashlib.sha256(self.policy.path.read_bytes()).hexdigest()
            except OSError:
                current_hash = ""
            if current_hash != decision.policy_hash:
                reason = "policy_changed"
            else:
                reason = self._budget_reason(cost)
        verdict = "allow" if approved and reason is None else "deny"
        reasons = [sanitise(reason, self.policy)] if reason else []
        self.audit.append(
            entry_type="resolution",
            ts=time.time(),
            call_id=decision.call_id,
            agent_id=decision.agent_id,
            tool=decision.tool,
            arguments_redacted={
                "approved": approved,
                "approver": sanitise(approver, self.policy),
            },
            verdict=verdict,
            reasons=reasons,
            risk_score=decision.risk_score,
            policy_hash=decision.policy_hash,
        )
        del self._pending[call_id]
        if verdict == "allow":
            self._calls_used += 1
            self._cost_used += cost
            if decision.observation is not None:
                self._remember_read(decision.call_id, decision.observation)
            if decision.outbound is not None:
                # The approved ask's payload leaves now: feed the
                # cross-chunk buffer, or a first chunk sent through
                # an approved ask is invisible to the second chunk's
                # junction check (F10).
                flow_agent, tool, checked = decision.outbound
                self._taint.note_outbound(flow_agent, tool, checked)
        return verdict

    def close(self) -> None:
        self.audit.close()
        # The memoisation caches are process-wide, so without this they
        # would retain raw argument strings, including denied
        # credentials, after this gate is done (CI latency fix review,
        # Dec 2026). Releasing them here is the lifecycle boundary: a
        # later gate rebuilds what it needs, and no secret outlives
        # its gate. Clearing is safe for any other live gate in the
        # same process: it only turns later hits into recomputation,
        # never into a wrong result.
        scan_variants.cache_clear()
        decode_readings.cache_clear()
        has_pattern.cache_clear()
        # The most-recent-agent cache is instance state, not a
        # process-wide cache, but it can still hold a raw agent id, so
        # it is cleared here too (Phase 6 review, Codex finding 8).
        self._last_agent = None
