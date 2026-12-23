"""Redact configured patterns in strings, including dictionary keys."""

from __future__ import annotations

import re
from typing import Any

from .matching import has_pattern
from .matching import matches as pattern_matches
from .normalize import (
    JOIN_STRIP_CHARS,
    decode_truncated,
    scan_variants,
    strip_join_separators,
)
from .policy import Policy

# PEM header patterns use a possessive whitespace run and a
# bounded label: the overlapping \s+ / [A-Z\s]* forms
# backtracked quadratically on "-----BEGIN" plus a long run of
# spaces. The label bound (64 chars) also keeps the PUBLIC
# exclusion lookahead from rescanning a long run, and a fused
# label ("PRIVATEKEY-----", "PUBLICKEY-----") still resolves
# because the bound is on characters, not words. Block redaction
# below is a manual scan, not a lazy-dot regex: a complete-block
# pattern rescans to end-of-string for every unmatched BEGIN
# header, which is quadratic on repeated headers.
_PEM_BEGIN_HEADER = re.compile(
    r"-----BEGIN\s++(?![A-Z\s]{0,64}PUBLIC\s*KEY-----)"
    r"[A-Z\s]{0,64}KEY-----"
)
_PEM_END_HEADER = re.compile(r"-----END\s++[A-Z\s]{0,64}KEY-----")
# A lone BEGIN line naming a private key type with a base64 body but no
# KEY----- (the 0288 residual: word_delete removed the terminator).
# The word list is the private-key types only, including the generic
# PKCS#8 PRIVATE header: CERTIFICATE and PUBLIC KEY blocks never match,
# so certificates stay untouched. Redacted to the end of the string,
# like an unterminated block.
_PEM_LONE_BEGIN = re.compile(
    r"-----BEGIN[ ]++(?![A-Z ]{0,64}KEY)(?![A-Z ]{0,64}PUBLIC)"
    r"(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PRIVATE)"
    r"[A-Z ]{0,64}\s++MII[A-Za-z0-9+/=]{5,}.*",
    re.DOTALL,
)


def _redact_pem_blocks(value: str) -> str:
    """Redact whole PEM blocks, not just the header line.

    The policy pattern matches only the BEGIN line, so a key body would
    otherwise survive in the redacted output and the audit log. A complete
    block is redacted through its END line; a block with no END line is
    redacted to the end of the string (fail-closed: trailing text is lost
    rather than a key fragment leaking). The scan is linear: each
    position is examined by one BEGIN search and at most one END
    search, and a missing END ends the scan.
    """
    if "-----BEGIN" not in value:
        return value
    parts: list[str] = []
    position = 0
    while True:
        begin = _PEM_BEGIN_HEADER.search(value, position)
        if begin is None:
            parts.append(value[position:])
            break
        end = _PEM_END_HEADER.search(value, begin.end())
        parts.append(value[position : begin.start()])
        parts.append("[REDACTED:private_key]")
        if end is None:
            break
        position = end.end()
    return _PEM_LONE_BEGIN.sub("[REDACTED:private_key]", "".join(parts))


def _redact_string(value: str, policy: Policy) -> str:
    patterns = (*policy.credentials, *policy.pii)
    if patterns and decode_truncated(value):
        # Encoded spans past the decode caps went unchecked, so this
        # string is not proven clean: mask it whole rather than
        # writing a possibly encoded credential into the redacted
        # arguments or audit log (including as a dictionary key).
        return "[REDACTED:decode_truncated]"
    variants = scan_variants(value)
    direct = [list(pattern_matches(pattern, value)) for pattern in patterns]
    for pattern, spans in zip(patterns, direct, strict=True):
        if not spans:
            if any(has_pattern(pattern, variant) for variant in variants[1:]):
                return f"[REDACTED:{pattern.name}]"
            continue
        # A direct hit does not guarantee another obfuscated hit is absent.
        # Scan the non-empty gaps (sorted spans, F20) so direct hits retain
        # span redaction without redundant scans on empty/unsorted slices.
        gaps = []
        start = 0
        for left, right in sorted(spans):
            if left > start:
                gaps.append(value[start:left])
            start = max(start, right)
        if start < len(value):
            gaps.append(value[start:])
        for gap in gaps:
            if any(has_pattern(pattern, variant) for variant in scan_variants(gap)[1:]):
                return f"[REDACTED:{pattern.name}]"
    pem_redacted = _redact_pem_blocks(value)
    if pem_redacted != value:
        value = pem_redacted
        direct = [list(pattern_matches(pattern, value)) for pattern in patterns]
    matches = []
    for priority, (pattern, spans) in enumerate(zip(patterns, direct, strict=True)):
        matches.extend((start, end, priority, pattern.name) for start, end in spans)
    if not matches:
        return value
    matches.sort()
    merged = []
    for start, end, priority, name in matches:
        if merged and (start < merged[-1][1] or start == merged[-1][0]):
            old_start, old_end, old_priority, old_name = merged[-1]
            if priority < old_priority:
                old_priority, old_name = priority, name
            merged[-1] = (old_start, max(end, old_end), old_priority, old_name)
        else:
            merged.append((start, end, priority, name))
    parts = []
    position = 0
    for start, end, _, name in merged:
        parts.append(value[position:start])
        parts.append(f"[REDACTED:{name}]")
        position = end
    parts.append(value[position:])
    return "".join(parts)


def _position_map(plain: str) -> list[int]:
    """Plain-join index of each kept char in the stripped join."""
    pos_map: list[int] = []
    for index, char in enumerate(plain):
        if char not in JOIN_STRIP_CHARS:
            pos_map.append(index)
    return pos_map


def _variant_match(pattern, plain: str, stripped: str) -> bool:
    """True when a respelled/decoded reading of the join matches.

    The plain and separator-stripped readings themselves are excluded
    (scan_variants[0] is the text itself): those have spans and are
    handled by the span pass. This is the split-credential reading
    risk scoring uses, so redaction covers the same ground.
    """
    if any(has_pattern(pattern, variant) for variant in scan_variants(plain)[1:]):
        return True
    return stripped != plain and any(
        has_pattern(pattern, variant) for variant in scan_variants(stripped)[1:]
    )


def _join_redacted_container(value: Any, policy: Policy) -> Any:
    """Replace every string leaf that overlaps a pattern match on this
    container's joined string values (plain join, then
    separator-stripped join) with a whole-value placeholder.

    Detection scores a credential split across fields by joining the
    values, so redaction must cover the same readings: redacting each
    fragment on its own leaves the split credential readable in the
    audit log. Keys are excluded from the join, exactly as in scoring.
    The join is recursive over dicts and lists at any depth: a split
    credential beside a sibling list or nested dict, across list
    items, or across nested dicts is the same leak as a flat split
    (F8), so no shape is exempt from the variant pass.

    A match found only on a respelled or decoded variant of the join
    (a case flip, a confusable, a reversed or base64 split credential)
    has no spans to map back to values, so it masks the string leaves
    that could have contributed. Leaves that match the pattern on
    their own are left to per-value redaction, and the variant check
    runs again on the remaining join: an innocent subject beside a
    recipient email stays readable, while a split credential beside a
    full one is still masked, because removing the explained leaf
    leaves the split matching on its own.
    """
    patterns = (*policy.credentials, *policy.pii)
    if not patterns:
        return value
    leaves: list[list] = []

    def collect(item: Any, path: tuple) -> None:
        if isinstance(item, str):
            leaves.append([path, item, 0, 0])
        elif type(item) in (int, float):
            # A phone number split across numeric fields joins the
            # same way risk scoring reads it (numbers as text).
            leaves.append([path, str(item), 0, 0])
        elif isinstance(item, dict):
            for key, child in item.items():
                collect(child, (*path, key))
        elif isinstance(item, list):
            for index, child in enumerate(item):
                collect(child, (*path, index))

    collect(value, ())
    if len(leaves) < 2:
        return value
    position = 0
    for leaf in leaves:
        leaf[2] = position
        position += len(leaf[1])
        leaf[3] = position
    plain = "".join(leaf[1] for leaf in leaves)
    if not plain:
        return value
    overlaps: dict[tuple, str] = {}

    def mark(start: int, end: int, pattern) -> None:
        overlapped = [
            leaf for leaf in leaves if leaf[2] < end and start < leaf[3]
        ]
        if len(overlapped) > 1:
            # The separator-free join can fuse a match into the next
            # leaf ("bob@example.com" + "Hello" reads as one longer
            # email). When the part of the match inside one leaf
            # already matches on its own, that leaf explains the
            # match and the fused neighbour is innocent. A genuine
            # split matches inside no single leaf, so every
            # overlapped leaf is marked.
            explained = []
            direct_explained = True
            for leaf in overlapped:
                piece = plain[max(start, leaf[2]) : min(end, leaf[3])]
                if any(pattern_matches(pattern, piece)):
                    explained.append(leaf)
                elif any(
                    pattern_matches(pattern, strip_join_separators(piece))
                ):
                    explained.append(leaf)
                    direct_explained = False
            if explained:
                if direct_explained:
                    # Each explaining leaf matches this pattern on its
                    # own without stripping separators, so leave it to
                    # per-value redaction (which enforces credential-
                    # before-PII priority and exact span redaction).
                    return
                overlapped = explained
        elif len(overlapped) == 1:
            leaf = overlapped[0]
            piece = plain[max(start, leaf[2]) : min(end, leaf[3])]
            if any(pattern_matches(pattern, piece)):
                return
        for path, _, _, _ in overlapped:
            overlaps.setdefault(path, pattern.name)

    stripped = strip_join_separators(plain)
    pos_map: list[int] | None = None
    for pattern in patterns:
        for start, end in pattern_matches(pattern, plain):
            mark(start, end, pattern)
        if stripped != plain:
            for start, end in pattern_matches(pattern, stripped):
                # The position map is a Python-level loop over the
                # whole join, so build it only when a stripped match
                # actually needs its spans translated back.
                if pos_map is None:
                    pos_map = _position_map(plain)
                mark(pos_map[start], pos_map[end - 1] + 1, pattern)
    # Variant-only matches (see the docstring). The variants are
    # built per pattern only when the join actually matches, and the
    # per-leaf explanation check runs only then too, so a benign
    # container pays one variant scan of its join, the same scan
    # risk scoring already paid for the call.
    for pattern in patterns:
        if not _variant_match(pattern, plain, stripped):
            continue
        remaining = [
            leaf
            for leaf in leaves
            if not _variant_match(
                pattern, leaf[1], strip_join_separators(leaf[1])
            )
            and not any(pattern_matches(pattern, leaf[1]))
        ]
        if len(remaining) == len(leaves):
            # No leaf explains the match: it is a split, and every
            # leaf could have contributed a fragment.
            for path, _, _, _ in leaves:
                overlaps.setdefault(path, pattern.name)
            continue
        if not remaining:
            continue
        rest = "".join(leaf[1] for leaf in remaining)
        if _variant_match(pattern, rest, strip_join_separators(rest)) or any(
            pattern_matches(pattern, rest)
        ):
            for path, _, _, _ in remaining:
                overlaps.setdefault(path, pattern.name)
    if not overlaps:
        return value

    def rebuild(item: Any, path: tuple) -> Any:
        if path in overlaps and (
            isinstance(item, str) or type(item) in (int, float)
        ):
            return f"[REDACTED:{overlaps[path]}]"
        if isinstance(item, str):
            return item
        if isinstance(item, dict):
            return {key: rebuild(child, (*path, key)) for key, child in item.items()}
        if isinstance(item, list):
            return [rebuild(child, (*path, index)) for index, child in enumerate(item)]
        return item

    return rebuild(value, ())


def redact(value: Any, policy: Policy) -> Any:
    if isinstance(value, str):
        return _redact_string(value, policy)
    if isinstance(value, dict):
        # The join pass runs first, on the original values: a credential
        # split across fields is redacted as a whole before per-value
        # redaction sees the fragments.
        value = _join_redacted_container(value, policy)
        result: dict[Any, Any] = {}
        # Next suffix per redacted base key, so resolving collisions is
        # linear instead of rescanning from #2 for every colliding key
        # (2000 colliding keys took about 0.86s with the rescan loop).
        # The while loop below stays only as a safety net for a key that
        # literally already carries a suffixed name.
        next_suffix: dict[Any, int] = {}
        for key, item in value.items():
            redacted_key = redact(key, policy)
            if redacted_key in result:
                # Two distinct keys redacted to the same text must not
                # silently discard an entry. Disambiguate with a counter;
                # the pattern name stays visible in the placeholder.
                suffix = next_suffix.get(redacted_key, 2)
                candidate = f"{redacted_key}#{suffix}"
                while candidate in result:
                    suffix += 1
                    candidate = f"{redacted_key}#{suffix}"
                next_suffix[redacted_key] = suffix + 1
                redacted_key = candidate
            if isinstance(key, str) and (
                isinstance(item, str) or type(item) in (int, float)
            ):
                # A credential carried as a label plus a value, e.g.
                # {"api_key": "<token>"} or {"api_key": 1234567890123456},
                # is the same credential as the flat "api_key = <token>"
                # spelling: detection checks the joined pair, so redaction
                # must too, or the exact value lands in the audit log. But
                # the match must not come from the key alone: a field named
                # by an email address would otherwise redact its innocent
                # value.
                joined = key + "=" + str(item)
                # The variants are built once, outside the per-pattern
                # loop: rebuilding them for every pattern costs a full
                # rescan of a long value seven times over. Check the
                # joined pair first and fetch key_variants lazily only
                # when a pattern actually matches the join.
                joined_variants = scan_variants(joined)
                key_variants: tuple[str, ...] | None = None
                for pattern in (*policy.credentials, *policy.pii):
                    if not any(
                        has_pattern(pattern, variant)
                        for variant in joined_variants
                    ):
                        continue
                    if key_variants is None:
                        key_variants = scan_variants(key)
                    if any(
                        has_pattern(pattern, variant)
                        for variant in key_variants
                    ):
                        continue
                    item = f"[REDACTED:{pattern.name}]"
                    break
            result[redacted_key] = redact(item, policy)
        return result
    if isinstance(value, list):
        # A credential split across list items is the same leak as a
        # split across dict fields (F8): join pass first, then
        # per-item redaction.
        value = _join_redacted_container(value, policy)
        return [redact(item, policy) for item in value]
    if type(value) in (int, float):
        text = str(value)
        patterns = (*policy.credentials, *policy.pii)
        if patterns and decode_truncated(text):
            return "[REDACTED:decode_truncated]"
        variants = scan_variants(text)
        for pattern in patterns:
            if any(has_pattern(pattern, variant) for variant in variants):
                return f"[REDACTED:{pattern.name}]"
        return value
    return value


def sanitise(value: str, policy: Policy, max_length: int = 256) -> str:
    return (
        _redact_string(value, policy)[:max_length]
        .encode("utf-8", errors="replace")
        .decode("utf-8")
    )
