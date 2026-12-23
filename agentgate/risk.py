"""History-independent deterministic risk scoring."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from .matching import has_pattern
from .models import ToolCall
from .normalize import scan_variants, strip_join_separators
from .policy import Pattern, Policy


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif type(value) in (int, float):
        # A phone number passed as a JSON number is still PII.
        yield str(value)
    elif isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str):
                yield key
            yield from _strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _strings(child)


def _readings(value: Any) -> Iterator[str]:
    """Every string a pattern may match.

    The plain strings first, then each label=value pair (a credential
    carried as a dict entry), then all string values joined with no
    separator (a credential split across fields). Keys are excluded from
    the join, so a benign {"api_key": "short"} joins to "short" and does
    not match. The join is a scoring signal, not a denial: a split
    credential is a speculative reconstruction, so it raises the risk
    above the ask threshold and a human decides.
    """
    yield from _strings(value)

    def pairs(item: Any) -> Iterator[str]:
        if isinstance(item, dict):
            for key, child in item.items():
                if isinstance(key, str) and (
                    isinstance(child, str) or type(child) in (int, float)
                ):
                    yield key + "=" + str(child)
                yield from pairs(child)
        elif isinstance(item, list):
            for child in item:
                yield from pairs(child)

    yield from pairs(value)
    joined: list[str] = []

    def collect(item: Any) -> None:
        if isinstance(item, str):
            joined.append(item)
        elif type(item) in (int, float):
            joined.append(str(item))
        elif isinstance(item, dict):
            for child in item.values():
                collect(child)
        elif isinstance(item, list):
            for child in item:
                collect(child)

    collect(value)
    if len(joined) > 1:
        plain = "".join(joined)
        yield plain
        # A credential split across fields with a separator between the
        # parts ("AKIA7Q2R9M", "-", "4N6P8T1V3X") does not match the
        # plain join; stripping the separators reconstructs it. Same
        # reading as redaction (see normalize.JOIN_STRIP_CHARS).
        stripped = strip_join_separators(plain)
        if stripped != plain:
            yield stripped


def has_match(value: Any, patterns: tuple[Pattern, ...]) -> bool:
    return any(
        has_pattern(pattern, variant)
        for text in _readings(value)
        for variant in scan_variants(text)
        for pattern in patterns
    )


def score(call: ToolCall, policy: Policy) -> int:
    rule = policy.tools.get(call.tool)
    total = 0 if rule is None else rule.sensitivity + min(rule.cost * 5, 20)
    total += 50 if has_match(call.arguments, policy.credentials) else 0
    total += 20 if has_match(call.arguments, policy.pii) else 0
    return min(total, 100)


def band(risk_score: int) -> str:
    """Return the informational band for a score in the 0 to 100 range."""
    if type(risk_score) is not int or not 0 <= risk_score <= 100:
        raise ValueError("risk score must be an integer from 0 to 100")
    if risk_score < 30:
        return "low"
    if risk_score < 60:
        return "medium"
    return "high"
