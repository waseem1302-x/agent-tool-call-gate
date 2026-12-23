"""Pattern matching with bounded windows for the configured email pattern.

Use 128 characters before @ and 256 starting at @: the local part is at
most 64 characters, while a domain can reach 253, with room for a terminator.
This deviates from the symmetric 128/128 window in design D-7 (section 8).
"""

from __future__ import annotations

import functools
from collections.abc import Iterator

from .policy import _IGNORECASE_SPECIALS, Pattern, prefilter_passes


def matches(pattern: Pattern, text: str) -> Iterator[tuple[int, int]]:
    if not prefilter_passes(pattern, text):
        return
    if not pattern._is_email_windowed:
        yield from ((m.start(), m.end()) for m in pattern.compiled.finditer(text))
        return
    # One bounded, disjoint window per at-sign (F20): neither local-part nor
    # domain contains "@", so bounding by (prev_at + 1, next_at) guarantees
    # every character is scanned at most once and spans are ordered with no
    # duplicates.
    prev_at = -1
    index = text.find("@")
    while index >= 0:
        next_at = text.find("@", index + 1)
        start = max(prev_at + 1, index - 128)
        end = min(len(text), index + 256)
        if next_at >= 0:
            end = min(end, next_at)
        for match in pattern.compiled.finditer(text[start:end]):
            yield start + match.start(), start + match.end()
        prev_at = index
        index = next_at


def _has_email_windowed(pattern: Pattern, text: str) -> bool:
    prev_at = -1
    index = text.find("@")
    while index >= 0:
        next_at = text.find("@", index + 1)
        start = max(prev_at + 1, index - 128)
        end = min(len(text), index + 256)
        if next_at >= 0:
            end = min(end, next_at)
        if pattern.compiled.search(text[start:end]):
            return True
        prev_at = index
        index = next_at
    return False


def _has_pattern_uncached(pattern: Pattern, text: str) -> bool:
    literal = pattern._prefilter_folded
    if literal is not None:
        if pattern._ignorecase:
            if text.isascii():
                if literal not in text.lower():
                    return False
            elif literal not in text.translate(_IGNORECASE_SPECIALS).casefold():
                return False
        elif literal not in text:
            return False
    if not pattern._is_email_windowed:
        return pattern.compiled.search(text) is not None
    return _has_email_windowed(pattern, text)


# Long-text-only memoisation (CI latency fix, Dec 2026): the same
# (pattern, variant) pair is checked in scoring, the credential check,
# and redaction, so one 8 KiB email evaluate pays for the same long
# regex searches several times over (923 regex searches in one cold
# email evaluate, 25 ms of its 52 ms, most of them repeats of pairs
# already checked). Short texts are deliberately NOT cached: caching
# all lengths was tried and measured, and the frozen-dataclass key
# hashing cost more than the prefilter checks it saved (clean per-call
# time went from 2.99 ms to 4.53 ms). Long texts are different: a regex
# search over several KiB costs far more than hashing the key. The
# cache is bounded (128 entries) and holds only references to strings
# the caller already owns, so it cannot pin much memory. Only texts up
# to the gate's 64 KiB input limit are cached at all: a direct call
# with a longer text runs uncached, so the cache cannot be made to
# retain an arbitrarily large string.
_HAS_PATTERN_CACHE_MIN_LEN = 1024
_HAS_PATTERN_CACHE_MAX_LEN = 65536
_has_pattern_cached_long = functools.lru_cache(maxsize=128)(_has_pattern_uncached)


def has_pattern(pattern: Pattern, text: str) -> bool:
    n = len(text)
    if _HAS_PATTERN_CACHE_MIN_LEN < n <= _HAS_PATTERN_CACHE_MAX_LEN:
        return _has_pattern_cached_long(pattern, text)
    literal = pattern._prefilter_folded
    if literal is not None:
        if pattern._ignorecase:
            if text.isascii():
                if literal not in text.lower():
                    return False
            elif literal not in text.translate(_IGNORECASE_SPECIALS).casefold():
                return False
        elif literal not in text:
            return False
    if not pattern._is_email_windowed:
        return pattern.compiled.search(text) is not None
    return _has_email_windowed(pattern, text)


has_pattern.cache_info = _has_pattern_cached_long.cache_info
has_pattern.cache_clear = _has_pattern_cached_long.cache_clear
