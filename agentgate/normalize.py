"""Bounded normalization for paths, text, and tool-name disguise detection."""

from __future__ import annotations

import base64
import binascii
import functools
import re
import threading
import unicodedata
from collections import OrderedDict, namedtuple
from urllib.parse import unquote

_FORMAT = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))
_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "ј": "j",
        "ѕ": "s",
        "і": "i",
        "ı": "i",
        "ї": "i",
        "Ӏ": "l",
        "ӏ": "l",  # Casefolded form of U+04C0.
        "ґ": "r",
        "А": "A",
        "Е": "E",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Х": "X",
        "У": "Y",
        "Ј": "J",
        "Ѕ": "S",
        "І": "I",
        "Ї": "I",
        "Ґ": "R",
        "ο": "o",
        "ρ": "p",
        "ν": "v",
        "κ": "k",
        "α": "a",
        "ε": "e",
        "τ": "t",
        "ι": "i",
        "μ": "u",
        "Ο": "O",
        "Ρ": "P",
        "Ν": "V",
        "Κ": "K",
        "Α": "A",
        "Ε": "E",
        "Τ": "T",
        "Ι": "I",
        "Μ": "U",
    }
)
_OPAQUE = re.compile(r"[A-Za-z0-9+/=]{16,}\Z")
_OPAQUE_SEPARATORS = str.maketrans("", "", "._-")

# Separators a credential split across fields may hide behind. A split
# token is reconstructed by joining the field values with no separator
# and by stripping these separators from that join; both readings are
# shared by risk scoring and by redaction, so a fragment the gate
# scores as a possible credential is also the fragment the audit log
# redacts. Whitespace is deliberately NOT in this set: stripping it
# would fuse an ordinary sentence after a credential label into a fake
# token ("api key is configured in version 2 ..." reads as one long
# key), which is the C4 false positive all over again. A split whose
# parts are separated by a space inside a field value is the documented
# residual. Keep the two in sync: see the join-parity test.
JOIN_STRIP_CHARS = "-_.,:;"
_JOIN_STRIP_TABLE = str.maketrans("", "", JOIN_STRIP_CHARS)


def strip_join_separators(value: str) -> str:
    """Remove the separators from a joined reading, for split-credential
    reconstruction."""
    return value.translate(_JOIN_STRIP_TABLE)


def percent_decode(value: str) -> str:
    """Decode valid percent escapes at most three times; invalid escapes stay literal."""
    if "%" not in value:
        return value
    for _ in range(3):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return value


def normalize_text(value: str) -> str:
    if value.isascii():
        return value
    return unicodedata.normalize("NFKC", value).translate(_FORMAT)


def normalize_path(value: str) -> str:
    return normalize_text(percent_decode(value))


def normalize_tool_name(value: str) -> str:
    return normalize_text(value).strip().casefold().translate(_CONFUSABLES)


def fold_confusables(value: str) -> str:
    """Map lookalike Cyrillic/Greek letters back to their Latin twins."""
    if value.isascii():
        return value
    return value.translate(_CONFUSABLES)


_LINE_BOUNDARY = re.compile(r"[\r\n\v\f\t\x1c-\x1e\x85\u2028\u2029]+")


def _looks_char_spaced(value: str) -> bool:
    """True when most whitespace-separated tokens are single characters.

    That is exactly how char_space spells text: it inserts a space after
    every character. An ordinary sentence never looks like this.
    """
    tokens = value.split()
    return len(tokens) >= 2 and sum(1 for token in tokens if len(token) == 1) * 2 > len(
        tokens
    )


def _despace(value: str) -> str:
    """Rejoin text whose characters were separated by single spaces.

    A run of two or more spaces is a real word boundary and becomes one
    space; a single space is an inserted separator and is dropped. That is
    exactly how char_space spells the original: it inserts a space after
    every character, so within-word gaps are single and between-word gaps
    are double.
    """
    out = []
    for chunk in re.split(r"( +)", value):
        if not chunk:
            continue
        if chunk[0] == " ":
            if len(chunk) >= 2:
                out.append(" ")
        else:
            out.append(chunk)
    return "".join(out)


_PUNCT_STRIP = str.maketrans("", "", ".,;")


def _strip_punct(value: str) -> str:
    """Remove the sentence punctuation an attacker may insert mid-word."""
    return value.translate(_PUNCT_STRIP)


def _collapse_whitespace(value: str) -> str:
    """Remove whitespace runs of two or more and normalize a single
    whitespace run to one space.

    A whitespace mutation can insert a double space in the middle of a
    word (a newline split, then its line break replaced by a space) and
    a tab between words. Removing line breaks alone leaves the double
    space, so the label stays split; stripping every space rejoins the
    label but also eats the separator before the token. Collapsing
    recovers both: the double space inside the word disappears and the
    single tab becomes the separator. An ordinary sentence is
    unchanged (its gaps are single spaces), so this reading cannot
    invent a credential out of one.
    """
    return re.sub(r"\s+", lambda m: "" if len(m.group(0)) >= 2 else " ", value)


def _canonical_reading(value: str) -> str:
    """Undo the respellings in one pass, in the order that recovers the
    original: percent-decode, fold confusables, rejoin char-spaced text
    (only when it looks char-spaced), collapse whitespace runs, and
    strip inserted punctuation. Respacing comes before stripping
    punctuation: removing an inserted comma first would leave a double
    space where it was, and the respacer would keep one space, so the
    token would stay split. Collapsing comes before stripping for the
    same reason: a double space left by a removed comma would otherwise
    survive as a split inside the word."""
    # Percent-decoding can reveal characters normalization would have
    # removed or folded (a percent-encoded zero-width space or
    # fullwidth letter), so normalize AFTER decoding, in the same
    # order normalize_path uses; otherwise the two disagree and the
    # reconstructed cleartext is never scanned (F12).
    text = fold_confusables(normalize_text(percent_decode(value)))
    if _looks_char_spaced(text):
        text = _despace(text)
    # The line-join removes a line break or tab outright: one inside a
    # token rejoins it. (A break between the label and the token is
    # recovered instead by the collapse reading in scan_variants, which
    # turns a single break into a space; the two readings are separate
    # variants because one string cannot do both.)
    text = _LINE_BOUNDARY.sub("", text)
    text = _strip_punct(text)
    return text


_TOKEN_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/="
)
_TOKEN_RUN = re.compile(r"[A-Za-z0-9\-._~+/=]+")


def _token_like(run: str) -> bool:
    """True when a token-char run looks like part of a credential, not prose.

    A run is token-like when it carries a digit or a ``-``/``_`` separator,
    is mixed-case, or is all-caps and at least 8 chars. An ordinary English
    word is none of those: all-lowercase letters only.
    """
    if run.islower() and run.isalpha():
        return False
    if any(ch.isdigit() or ch in "-_" for ch in run):
        return True
    if len(run) >= 8 and run.isupper():
        return True
    return any(ch.islower() for ch in run) and any(ch.isupper() for ch in run)


def _single_space_joins(value: str, cap: int = 32) -> list[str]:
    """One variant per single space, removing it only when both adjacent
    token-char runs are at least 6 chars and at least one is token-like.

    This recovers a real token split by one space ("sk-proj-AbCd
    EfGhIjKlMnOpQrSt") without the failure of stripping every space,
    which joins a whole sentence into a fake token ("The api key is
    configured in version 2 ..." read as one long key). Prose words are
    all-lowercase, so neither side of an ordinary word gap is token-like
    and no variant is emitted for it.
    """
    out: list[str] = []
    i = value.find(" ")
    while i >= 0:
        left_start = i
        while left_start > 0 and value[left_start - 1] in _TOKEN_CHARS:
            left_start -= 1
        right_end = i + 1
        while right_end < len(value) and value[right_end] in _TOKEN_CHARS:
            right_end += 1
        left, right = value[left_start:i], value[i + 1 : right_end]
        if (
            len(left) >= 6
            and len(right) >= 6
            and (_token_like(left) or _token_like(right))
        ):
            out.append(value[:i] + value[i + 1 :])
            if len(out) >= cap:
                break
        i = value.find(" ", i + 1)
    return out


def _build_scan_variants(value: str) -> tuple[str, ...]:
    normalized = normalize_text(value)
    folded = fold_confusables(normalized)
    decoded = percent_decode(normalized)
    # F12: percent-decoding can reveal zero-width/fullwidth characters
    # that normalization-before-decoding never saw, while
    # normalize_path (decode, then normalize) reconstructs the
    # cleartext. Scan the re-normalized decoded family too, so
    # credential detection, risk scoring, and redaction agree with
    # the path that would be executed.
    decoded_normalized = normalize_text(decoded)
    decoded_folded = fold_confusables(decoded_normalized)
    # Normalizing first can also break a percent escape (a combining
    # mark composing with the escape's last hex digit), so scan the
    # decode-first order normalize_path uses as well.
    raw_decoded = normalize_text(percent_decode(value))
    raw_folded = fold_confusables(raw_decoded)
    decoded_only_folded = fold_confusables(decoded)
    variants: list[str] = [
        value,
        normalized,
        decoded,
        decoded_normalized,
        normalized.upper(),
        folded,
        decoded_only_folded,
        decoded_folded,
        decoded.upper(),
        decoded_normalized.upper(),
        raw_decoded,
        raw_folded,
        raw_decoded.upper(),
    ]
    # Deduplicate base forms before running line-join, punctuation-strip,
    # and whitespace-collapse regex passes: on ASCII strings all five
    # forms collapse to one, avoiding 4-5x redundant regex work.
    unique_bases = tuple(
        dict.fromkeys(
            (normalized, folded, decoded_normalized, decoded_folded, raw_decoded)
        )
    )
    for base in unique_bases:
        variants.append(_LINE_BOUNDARY.sub("", base))
        variants.append(_strip_punct(base))
        variants.append(_collapse_whitespace(base))
    # A token split by a single space is recovered by removing that one
    # space, but only when both sides look like parts of a token (see
    # _single_space_joins). Stripping every whitespace run used to do this
    # job, and it was unsafe: it joins a label to the following words of
    # an ordinary sentence ("The api key is configured in version 2 for
    # all users." read as one long fake key), so the full-strip reading
    # is gone. The targeted joins keep the single-space-split detection
    # while prose stays prose.
    for base in dict.fromkeys(
        (normalized, folded, decoded_normalized, decoded_folded)
    ):
        variants.extend(_single_space_joins(base))
    # The taint-style despace instead drops single spaces and keeps
    # double spaces as one, which recovers the original exactly,
    # including the space in a label such as a PEM header. It is emitted
    # only when the string looks char-spaced.
    if _looks_char_spaced(normalized):
        variants.append(_despace(normalized))
        if folded != normalized:
            variants.append(_despace(folded))
    if decoded_normalized != normalized and _looks_char_spaced(
        decoded_normalized
    ):
        variants.append(_despace(decoded_normalized))
        if decoded_folded != decoded_normalized:
            variants.append(_despace(decoded_folded))
    # The canonical reading covers two-mutation respellings (an encoding
    # plus a case flip, a homoglyph, or spacing) that no single variant
    # recovers on its own.
    canonical = _canonical_reading(normalized)
    variants.append(canonical)
    variants.append(canonical.upper())
    if value != normalized:
        raw_canonical = _canonical_reading(value)
        variants.append(raw_canonical)
        variants.append(raw_canonical.upper())
    # Decode readings (K1): an encoded credential or secret is the same
    # credential or secret. Each decoded string contributes its raw,
    # normalized, folded, and uppercased forms, mirroring the existing
    # families, so the credential patterns, risk scoring, and
    # redaction all see the same decoded text. The normalized form
    # matters: a hex-encoded fullwidth token decodes to fullwidth
    # characters, which only NFKC turns back into ASCII.
    for reading in decode_readings(value):
        if reading.isascii():
            variants.append(reading)
            variants.append(reading.upper())
        else:
            normalized_reading = normalize_text(reading)
            variants.append(reading)
            variants.append(normalized_reading)
            variants.append(fold_confusables(reading))
            variants.append(fold_confusables(normalized_reading))
            variants.append(reading.upper())
            variants.append(normalized_reading.upper())
        # The canonical reading despaces, line-joins, and strip-puncts
        # AFTER decoding: char_space + ROT13 and reverse + char_space
        # need the respelling undone in decode order, not before it.
        # Without this, a char-spaced ROT13 token decodes to a
        # char-spaced token, which no credential pattern matches.
        canonical_reading = _canonical_reading(reading)
        variants.append(canonical_reading)
        variants.append(canonical_reading.upper())
    return tuple(dict.fromkeys(variants))


# Memoised variant construction (CI latency fix, Dec 2026): one evaluate
# scans the same leaf in scoring, the credential check, and redaction,
# so rebuilding the variants each time paid the decode work 4-5 times
# over (27,384 builds for 1,489 distinct strings in the 1000-case
# mixed loop). The cache is safe because the builder is a pure function
# of the string and callers only iterate or slice the result, never
# mutate it. Short leaves (at most 1024 chars) use the 512-entry
# cache, where the repeats are; long leaves use a second, tiny cache
# (4 entries). Both caches are also bounded by total retained
# characters: the raised decode reading cap (0.3.2) lets one
# span-dense leaf build thousands of variants, so an entry-count
# bound alone no longer bounds memory. An entry larger than the
# whole budget is built uncached. Inputs over 8192 chars cannot
# occur (the input limit), and are built uncached.
_SCAN_CACHE_MAX_LEN = 1024
# Cover joined readings of 8 KiB leaves (key=value and container joins up
# to the 64 KiB input limit, matching matching._HAS_PATTERN_CACHE_MAX_LEN),
# while total retained memory remains strictly bounded by _SCAN_CACHE_MAX_CHARS.
_SCAN_CACHE_MAX_LONG_LEN = 65536
_SCAN_CACHE_MAX_CHARS = 16 * 1024 * 1024
_CacheInfo = namedtuple("CacheInfo", ["hits", "misses", "maxsize", "currsize"])


class _VariantCache:
    """LRU cache bounded by entries and by total retained characters."""

    def __init__(self, maxsize: int, max_chars: int):
        self._maxsize = maxsize
        self._max_chars = max_chars
        self._entries: OrderedDict[str, tuple[tuple[str, ...], int]] = (
            OrderedDict()
        )
        self._chars = 0
        self._hits = 0
        self._misses = 0
        self._lock = threading.Lock()

    def __call__(self, value: str) -> tuple[str, ...]:
        with self._lock:
            entry = self._entries.get(value)
            if entry is not None:
                self._hits += 1
                self._entries.move_to_end(value)
                return entry[0]
            self._misses += 1
        variants = _build_scan_variants(value)
        size = len(value) + sum(len(variant) for variant in variants)
        if size > self._max_chars:
            return variants
        with self._lock:
            existing = self._entries.get(value)
            if existing is not None:
                self._entries.move_to_end(value)
                return existing[0]
            self._entries[value] = (variants, size)
            self._chars += size
            while (
                len(self._entries) > self._maxsize
                or self._chars > self._max_chars
            ):
                _, (_, evicted) = self._entries.popitem(last=False)
                self._chars -= evicted
        return variants

    def cache_info(self):
        with self._lock:
            return _CacheInfo(
                self._hits, self._misses, self._maxsize, len(self._entries)
            )

    def cache_clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._chars = 0
            self._hits = 0
            self._misses = 0


_scan_variants_cached = _VariantCache(512, _SCAN_CACHE_MAX_CHARS)
_scan_variants_cached_long = _VariantCache(16, _SCAN_CACHE_MAX_CHARS)


def scan_variants(value: str) -> tuple[str, ...]:
    if len(value) <= _SCAN_CACHE_MAX_LEN:
        return _scan_variants_cached(value)
    if len(value) <= _SCAN_CACHE_MAX_LONG_LEN:
        return _scan_variants_cached_long(value)
    return _build_scan_variants(value)


scan_variants.cache_info = _scan_variants_cached.cache_info


def _scan_variants_cache_clear() -> None:
    _scan_variants_cached.cache_clear()
    _scan_variants_cached_long.cache_clear()


scan_variants.cache_clear = _scan_variants_cache_clear


# Decode readings (Phase 5 K1): a credential or secret carried
# base64-, hex-, ROT13- or reverse-encoded is the same credential or
# secret. All four decoders are deterministic; no network, no model.
# A decoded result is accepted only when it decodes strictly (base64
# with validate=True and correct padding, hex with even length) and
# reads as printable text; otherwise it is dropped, not guessed.

_HEX_CHARS = re.compile(r"[0-9a-fA-F]+")
_BASE64_CHARS = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_BASE64_URL_CHARS = re.compile(r"[A-Za-z0-9_-]+={0,2}")
_URLSAFE_TRANS = str.maketrans("-_", "+/")
_ROT13_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)
_QUOTED_SPAN = re.compile(r"'([^']*)'|\"([^\"]*)\"")
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")
_URLSAFE_B64_RUN = re.compile(r"[A-Za-z0-9_-]{12,}={0,2}")
_HEX_RUN = re.compile(r"[0-9a-fA-F]{16,}")
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/=]+")
_LONG_WHOLE_SEQUENCES: tuple[tuple[str, ...], ...] = (
    ("rot13",),
    ("reverse",),
    ("rot13", "reverse"),
)
_LONG_WHOLE_MAX_LEN = 16384


def _is_printable_text(value: str) -> bool:
    return bool(value) and all(
        char.isprintable() or char in "\r\n\t" for char in value
    )


def _hex_decode(value: str) -> str | None:
    text = value.strip()
    if len(text) < 8 or len(text) % 2 or not _HEX_CHARS.fullmatch(text):
        return None
    try:
        decoded = bytes.fromhex(text).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return decoded if _is_printable_text(decoded) else None


def _base64_decode(value: str) -> str | None:
    """Decode standard or URL-safe base64, padded or unpadded (F21)."""
    text = value.strip()
    if len(text) < 8:
        return None
    if _BASE64_CHARS.fullmatch(text):
        std = text
    elif ("-" in text or "_" in text) and _BASE64_URL_CHARS.fullmatch(text):
        std = text.translate(_URLSAFE_TRANS)
    else:
        return None
    rem = len(std) % 4
    if rem == 1:
        return None
    if rem != 0:
        if "=" in std:
            return None
        std = std + "=" * (4 - rem)
    try:
        decoded = base64.b64decode(std, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return decoded if _is_printable_text(decoded) else None


_DECODER_BY_NAME = {
    "rot13": lambda value: value.translate(_ROT13_TABLE),
    "reverse": lambda value: value[::-1],
    "hex": _hex_decode,
    "base64": _base64_decode,
}

# The four single primitives plus every ordered pair of two
# primitives. The identity pairs for rot13 and reverse cancel out
# and percent decoding already repeats, but base64 over base64 and
# hex over hex are real double encodings: a whole double-encoded
# prose payload allowed even with no filler until issue #18 added
# them (the junction check already composed them, issue #15).
# Triples are excluded: the fuzz corpus has no case with three
# encodings, and a third layer doubles the variant count for
# nothing measured.
DECODE_SEQUENCES: tuple[tuple[str, ...], ...] = (
    tuple((name,) for name in _DECODER_BY_NAME)
    + tuple(
        (first, second)
        for first in _DECODER_BY_NAME
        for second in _DECODER_BY_NAME
        if first != second or first in ("base64", "hex")
    )
)


def decode_span(span: str, sequence: tuple[str, ...]) -> str | None:
    """Apply a decode sequence to one span; None when a step fails."""
    current: str | None = span
    for name in sequence:
        if current is None:
            return None
        current = _DECODER_BY_NAME[name](current)
    return current


def _sequence_is_prefix_preserving(sequence: tuple[str, ...]) -> bool:
    """True when every base64/hex step is preceded only by rot13.

    A reverse step before a base64/hex step flips the segment order,
    so the tail is no longer a prefix when that step runs. Those
    sequences fall back to whole-segment decoding.
    """
    for index, name in enumerate(sequence):
        if name in ("base64", "hex") and "reverse" in sequence[:index]:
            return False
    return True


def decode_segment(
    segment: str, sequence: tuple[str, ...], carries: dict[int, str]
) -> tuple[str | None, dict[int, str]]:
    """Decode one segment of a split encoded string.

    ``carries`` maps step indexes of base64/hex steps to leftover
    chars from the previous segment (a partial group at its end).
    Returns (decoded, new carries), or (None, {}) when the segment
    cannot decode under the sequence. A segment shorter than the
    decoder's minimum is carried whole to the next segment: on its
    own it decodes to nothing, but joined to the next segment it
    completes a group. That is the fix for an encoded split at a
    non-aligned offset: the tail alone is not valid base64, but its
    aligned prefix decodes and the head completes the straddling
    group. The segment sets stay correct because each segment's
    decoded piece is a contiguous piece of the joined decode, so a
    window spanning the junction is in no single segment's set.
    """
    if not _sequence_is_prefix_preserving(sequence):
        return None, {}
    current = segment
    new_carries: dict[int, str] = {}
    for index, name in enumerate(sequence):
        if name == "rot13":
            current = current.translate(_ROT13_TABLE)
        elif name == "reverse":
            current = current[::-1]
        elif name in ("base64", "hex"):
            group = 4 if name == "base64" else 2
            decoder = _base64_decode if name == "base64" else _hex_decode
            text = carries.get(index, "") + current
            cut = len(text) - (len(text) % group)
            if cut < 8:
                new_carries[index] = text
                current = ""
                continue
            decoded = decoder(text[:cut])
            if decoded is None:
                return None, {}
            new_carries[index] = text[cut:]
            current = decoded
        else:
            return None, {}
    return current, new_carries


# Bounds on decode work (review fix): a leaf is at most 8192 chars,
# but it can hold hundreds of quoted spans, and every span times every
# decode sequence yields a spliced copy. Without bounds one 8 KiB
# leaf packed with short quoted spans cost 34 seconds and 137 MiB for
# a single evaluate. The bounds keep the real shapes (one encoded
# value, or one encoded literal inside a larger leaf) while capping
# the work: a span shorter than 8 chars cannot hold a credential or a
# fragment on its own.
# A span longer than 4096 chars is never decoded as a whole
# (fix-round bound): a credential is at most ~2 KiB (a full RSA
# private key block is ~1.7 KiB, ~2.3 KiB base64-encoded) and an
# observed sentence in the corpus is at most 70 chars, so a longer
# span cannot be a single encoded credential or sentence. Decoding
# one costs a whole-leaf copy per sequence plus the variant expansion
# of each reading, which made one 8 KiB body cost ~340 ms per call.
# A credential inside a long leaf is still found through its own
# short span (a quoted span or a base64/hex run), and a long run
# still contributes its longest aligned prefix and suffix under the
# cap as derivative spans.
#
# Span and reading caps must never fail open (0.3.2 security fix):
# the old caps collected one fused run's sixteen suffix/prefix
# derivatives against the same 24-span budget as distinct runs, so
# two benign base64-shaped words (98 bytes with the payload) starved
# the payload span out entirely, and the 96-reading cap then stopped
# silently with no signal, for both credential scanning and taint.
# Primary spans (whole leaf, quoted spans, distinct runs) are now
# collected first, derivatives round-robin across runs after them,
# readings are generated sequence-major across primaries before any
# derivative, and decode_readings_status reports truncation whenever
# a primary span or a candidate reading went unchecked. Callers fail
# closed on truncation (gate: decode:truncated; taint: budget
# exhausted), exactly like the hash budgets. The caps are sized so
# ordinary benign encoded content stays well inside them: dozens of
# distinct base64 blobs or quoted strings in one leaf decode in full
# and allow; only a leaf packed past the caps denies, and it denies
# rather than passing unchecked.
_DECODE_MIN_SPAN = 8
_DECODE_MAX_SPAN = 4096
# Distinct quoted/run primary spans checked per leaf. The whole-leaf
# spans (one per cleaned base form) are always included on top.
_DECODE_MAX_PRIMARY_SPANS = 96
# Reading cap: a base allowance plus a per-primary allowance, capped
# absolutely, like the taint hash budgets. A primary span yields at
# most eighteen sequence readings (plus a percent-decoded twin of
# each, usually a duplicate), and measured benign spans yield about
# eight, so twelve per primary covers a full primary tier with
# headroom for derivative readings.
_DECODE_MAX_READINGS = 384
_DECODE_READINGS_PER_PRIMARY = 12
_DECODE_MAX_READINGS_CAP = 1024
_DECODE_MAX_SUFFIXES = 8
# Context kept around a decoded span in a long leaf: enough for any
# observed sentence or credential spanning the splice boundary (a
# sentence is at most 70 chars, a credential at most 62), without
# copying the whole leaf into every reading.
_DECODE_CONTEXT = 256

# Decode sequences in checking order: single strong decoders first,
# then double encodings, then the respellings. Sequence-major order
# across primary spans means every primary gets its base64 and hex
# reading before any span's rot13/reverse readings spend the cap, so
# filler spans cannot starve a later payload of the reading that
# matters. This is the same set as DECODE_SEQUENCES.
_DECODE_SEQUENCE_ORDER: tuple[tuple[str, ...], ...] = (
    ("base64",),
    ("hex",),
    ("rot13",),
    ("reverse",),
    ("base64", "base64"),
    ("hex", "hex"),
    ("base64", "hex"),
    ("hex", "base64"),
    ("rot13", "base64"),
    ("rot13", "hex"),
    ("reverse", "base64"),
    ("reverse", "hex"),
    ("base64", "rot13"),
    ("hex", "rot13"),
    ("base64", "reverse"),
    ("hex", "reverse"),
    ("rot13", "reverse"),
    ("reverse", "rot13"),
)


def _aligned_suffixes(text: str, group: int, minimum: int) -> list[str]:
    """Shorter suffixes of an encoded run whose length is a multiple of
    the decoder's group size.

    A run fused with an adjacent base64-shaped word (a table name in a
    join, a label in a leaf) does not decode as a whole, but the
    encoded value is the run's tail: a suffix whose length is a
    multiple of the group size. Only the longest few are tried; the
    fused prefix is short in the real shapes (a table name, a word),
    so eight suffixes cover it. A run longer than the span cap
    contributes its longest aligned suffix under the cap instead.
    """
    suffixes: list[str] = []
    length = min(len(text), _DECODE_MAX_SPAN)
    length -= length % group
    if length == len(text):
        # The run itself is already a span; start below it.
        length -= group
    while length >= minimum and len(suffixes) < _DECODE_MAX_SUFFIXES:
        suffixes.append(text[len(text) - length :])
        length -= group
    return suffixes


def _aligned_prefixes(text: str, group: int, minimum: int) -> list[str]:
    """Shorter prefixes of an encoded run whose length is a multiple
    of the decoder's group size.

    The mirror of _aligned_suffixes: a value fused with a following
    base64-shaped word (encoded prose with no separator before the
    next sentence) does not decode as a whole run, but its aligned
    prefix decodes to all but the last few bytes, which still
    carries the shingle evidence. Only the longest few are tried,
    for the same reason as suffixes. A run longer than the span cap
    contributes its longest aligned prefix under the cap instead.
    """
    prefixes: list[str] = []
    length = min(len(text), _DECODE_MAX_SPAN)
    length -= length % group
    if length == len(text):
        length -= group
    while length >= minimum and len(prefixes) < _DECODE_MAX_SUFFIXES:
        prefixes.append(text[:length])
        length -= group
    return prefixes


def _decode_bases(value: str) -> list[str]:
    """Leaf forms spans are collected from: raw and cleaned.

    Decoding only the raw leaf failed open on a single zero-width
    space inside a base64 value (normalizing strips it) and on one
    percent-encoded character of the encoding (percent-decoding
    restores it), for credentials and taint alike. The cleaned forms
    are the same ones scan_variants and the taint leaf variants
    already check in plain text, so an encoded value gets exactly
    the respelling tolerance a plain value gets: NFKC and format
    characters, percent escapes (iterated with normalizing to a
    bounded fixed point, so a zero-width space can hide inside a
    percent escape, a percent escape can encode the zero-width
    space, and the two can nest), confusable folding, line breaks
    inside an encoding (MIME base64 wraps at 76 columns), and
    whitespace between encoded chunks. Identical forms collapse, so
    an ordinary ASCII leaf has exactly one base, as before.
    """
    normalized = normalize_text(value)
    cleaned = normalized
    for _ in range(3):
        nxt = normalize_text(percent_decode(cleaned))
        if nxt == cleaned:
            break
        cleaned = nxt
    # Format characters beyond the zero-width set normalize_text
    # strips (soft hyphen, bidi marks) break an encoding the same
    # way, so one base drops every Unicode Cf character. ASCII has no
    # Cf characters, so skip the per-character scan on ASCII strings.
    cf_stripped = (
        cleaned
        if cleaned.isascii()
        else "".join(
            char for char in cleaned if unicodedata.category(char) != "Cf"
        )
    )
    bases = [
        value,
        normalized,
        percent_decode(normalized),
        cleaned,
        normalize_text(percent_decode(value)),
        fold_confusables(normalized),
        fold_confusables(cleaned),
        cf_stripped,
        _LINE_BOUNDARY.sub("", cf_stripped),
    ]
    # Whitespace between encoded chunks (space-separated base64 or
    # hex, char-spaced encodings): one base with the whitespace
    # removed, but only when the leaf actually looks like encoded
    # chunks. Stripping whitespace from ordinary prose would fuse a
    # sentence into a fake token, so prose tokens (plain lowercase
    # words) do not qualify; encoded chunks are token-like or
    # single characters.
    tokens = cf_stripped.split()
    if len(tokens) >= 2 and all(
        _B64_TOKEN.fullmatch(token) for token in tokens
    ):
        encoded_like = sum(
            1 for token in tokens if len(token) == 1 or _token_like(token)
        )
        if encoded_like * 2 >= len(tokens):
            bases.append("".join(tokens))
    return list(dict.fromkeys(bases))


def _aligned_middles(
    text: str, group: int, minimum: int
) -> list[tuple[int, str]]:
    """Overlapping centered slices for a run longer than _DECODE_MAX_SPAN.

    On an ~8192-char base64/hex run, prefix [:4096] and suffix [-4096:]
    meet at index 4096 with zero overlap, so a credential or secret
    straddling the seam is split in two (F22). Centered slices across
    each group alignment provide a ~2048-char overlap on both sides.
    """
    if len(text) <= _DECODE_MAX_SPAN:
        return []
    mid_len = _DECODE_MAX_SPAN - (_DECODE_MAX_SPAN % group)
    if mid_len < minimum:
        return []
    center = (len(text) - mid_len) // 2
    out: list[tuple[int, str]] = []
    for offset in range(group):
        start = center + offset
        end = start + mid_len
        if end > len(text):
            end -= group
        if end - start >= minimum:
            out.append((start, text[start:end]))
    return out


# One span: (base, start, end, text, group). ``group`` identifies the
# primary run a derivative came from (its index in the primary list),
# or -1 for a primary with no derivatives.
_DecodeSpan = tuple[str, int, int, str, int]


def _decode_span_tiers(
    value: str,
) -> tuple[list[_DecodeSpan], list[_DecodeSpan], list[str], bool]:
    """Primary spans, derivative spans, long bases, and whether primaries truncated.

    Primaries are the whole leaf (per base form), quoted spans, and
    distinct base64/hex runs, in position order. The base64 run
    pattern keeps padding only at the end: a ``=`` in the middle is a
    separator (``token=<base64>``), not padding, and including it
    fuses the label into one undecodable run. Derivatives are a
    run's aligned suffixes and prefixes (plus centered seam windows
    for runs over _DECODE_MAX_SPAN, F22), round-robin across runs so
    one fused run cannot starve another run's tail or head.

    The same span text at the same occurrence in two base forms is
    one span, not two: cleaning a leaf must not multiply the span
    budget. A span longer than _DECODE_MAX_SPAN is not a full-sequence
    primary; long bases still receive whole-leaf ROT13/reverse
    respellings (F22), a long run still contributes capped aligned
    prefix/suffix/middle derivatives, and a long quoted span still
    contributes the runs inside it.
    """
    primaries: list[_DecodeSpan] = []
    long_bases: list[str] = []
    # Derivative specs per primary run: (primary index, base, start,
    # end, run text, [(group, minimum), ...]).
    run_specs: list[tuple[int, str, int, int, str, list[tuple[int, int]]]] = []
    seen_occurrence: set[tuple[str, int]] = set()
    primary_count = 0
    truncated = False

    for base in _decode_bases(value):
        if len(base) <= _DECODE_MAX_SPAN:
            primaries.append((base, 0, len(base), base, -1))
        elif len(base) <= _LONG_WHOLE_MAX_LEN:
            long_bases.append(base)
        # Candidates in this base: (start, end, text, specs or None).
        candidates: dict[
            tuple[int, int], tuple[str, list[tuple[int, int]] | None]
        ] = {}
        if "'" in base or '"' in base:
            for match in _QUOTED_SPAN.finditer(base):
                if match.group(1) is not None:
                    start, end, inner = (
                        match.start(1),
                        match.end(1),
                        match.group(1),
                    )
                else:
                    start, end, inner = (
                        match.start(2),
                        match.end(2),
                        match.group(2),
                    )
                if _DECODE_MIN_SPAN <= len(inner) <= _DECODE_MAX_SPAN:
                    candidates.setdefault((start, end), (inner, None))
        for regex, group, minimum, urlsafe_only in (
            (_B64_RUN, 4, 12, False),
            (_URLSAFE_B64_RUN, 4, 12, True),
            (_HEX_RUN, 2, 8, False),
        ):
            if urlsafe_only and "-" not in base and "_" not in base:
                continue
            for match in regex.finditer(base):
                key = (match.start(), match.end())
                text = match.group(0)
                if urlsafe_only:
                    if "-" not in text and "_" not in text:
                        continue
                    mixed_case = any(c.islower() for c in text) and any(
                        c.isupper() for c in text
                    )
                    if (
                        not mixed_case
                        and not text.endswith("=")
                        and _base64_decode(text) is None
                    ):
                        # Avoid counting ordinary snake_case / kebab-case
                        # / UPPER_SNAKE_CASE identifiers as base64 runs.
                        continue
                elif not _token_like(text):
                    # A long plain lowercase word (or a lowercase
                    # path) is prose, not an encoded run: counting
                    # it as a primary would let an ordinary long
                    # report exhaust the span cap and deny. An
                    # encoded value that is itself one plain
                    # lowercase token is still caught as a whole
                    # leaf or quoted span; only an unquoted one
                    # inside prose is the residual.
                    continue
                if key in candidates:
                    existing_text, specs = candidates[key]
                    if specs is None:
                        specs = []
                        candidates[key] = (existing_text, specs)
                    if (group, minimum) not in specs:
                        specs.append((group, minimum))
                else:
                    candidates[key] = (text, [(group, minimum)])
        occurrence: dict[str, int] = {}
        for (start, end), (text, specs) in sorted(candidates.items()):
            index = occurrence.get(text, 0)
            occurrence[text] = index + 1
            if (text, index) in seen_occurrence:
                continue
            seen_occurrence.add((text, index))
            if len(text) > _DECODE_MAX_SPAN:
                # Not a primary, and not truncation: a long encoded
                # blob is a documented bound, not unchecked filler.
                # Its capped aligned ends and seam middle still decode
                # as derivatives.
                if specs:
                    run_specs.append(
                        (-1, base, start, end, text, specs)
                    )
                continue
            if primary_count >= _DECODE_MAX_PRIMARY_SPANS:
                # Past the cap the leaf fails closed whatever the
                # remaining spans hold, so stop collecting them:
                # a span-dense leaf stays bounded work.
                truncated = True
                break
            primary_count += 1
            primaries.append((base, start, end, text, len(primaries)))
            if specs:
                run_specs.append(
                    (len(primaries) - 1, base, start, end, text, specs)
                )

    # Derivatives, round-robin by depth across runs: every run's
    # longest suffix and prefix before any run's second pair.
    per_run: list[list[_DecodeSpan]] = []
    primary_spans = {(base, start, end) for base, start, end, _, _ in primaries}
    for group_id, base, start, end, text, specs in run_specs:
        derivatives: list[_DecodeSpan] = []
        seen_local: set[tuple[int, int]] = set()
        for spec_group, minimum in specs:
            for mid_start, mid_text in _aligned_middles(
                text, spec_group, minimum
            ):
                abs_start = start + mid_start
                abs_end = abs_start + len(mid_text)
                key = (abs_start, abs_end)
                if key not in seen_local and (base, abs_start, abs_end) not in primary_spans:
                    seen_local.add(key)
                    derivatives.append(
                        (base, abs_start, abs_end, mid_text, group_id)
                    )
            suffixes = _aligned_suffixes(text, spec_group, minimum)
            prefixes = _aligned_prefixes(text, spec_group, minimum)
            for depth in range(max(len(suffixes), len(prefixes))):
                pair: list[_DecodeSpan] = []
                if depth < len(suffixes):
                    suffix = suffixes[depth]
                    pair.append(
                        (base, end - len(suffix), end, suffix, group_id)
                    )
                if depth < len(prefixes):
                    prefix = prefixes[depth]
                    pair.append(
                        (base, start, start + len(prefix), prefix, group_id)
                    )
                for span in pair:
                    key = (span[1], span[2])
                    if key in seen_local:
                        continue
                    if (span[0], span[1], span[2]) in primary_spans:
                        continue
                    seen_local.add(key)
                    # Keep suffix/prefix pairs at the same depth
                    # together across specs by appending in depth
                    # order per spec; specs are at most two (base64
                    # and hex readings of one run).
                    derivatives.append(span)
        per_run.append(derivatives)
    derivatives_all: list[_DecodeSpan] = []
    depth = 0
    while True:
        added = False
        for derivatives in per_run:
            # Two spans per depth (suffix, prefix) in the common
            # single-spec case.
            for span in derivatives[depth * 2 : depth * 2 + 2]:
                derivatives_all.append(span)
                added = True
        if not added:
            break
        depth += 1
    return primaries, derivatives_all, long_bases, truncated


def _decode_readings_status(
    value: str,
) -> tuple[tuple[str, ...], bool]:
    """Decoded readings of a leaf and whether checking truncated.

    Every decode sequence is applied to every primary span
    (sequence-major), then to derivative spans for the sequences
    under which their primary run produced no reading: a derivative
    reading under a sequence the primary already decoded is a
    substring of the primary reading, while a sequence the primary
    failed (a fused prefix breaking the alignment, a double encoding
    whose outer layer only the tail survives) is exactly where the
    tail or head carries the value. Each decoded result is also
    tried percent-decoded (an encoding over a percent-encoded
    payload reveals the escapes only after the decode), and spliced
    back into its base form with _DECODE_CONTEXT chars of context on
    each side: the full-leaf copy per reading is what made the
    decode phase 6.3x slower on 8 KiB bodies, and splicing the whole
    filler into every reading is what diluted the decode-phase hash
    budget until an encoded prose payload after four filler
    sentences allowed (issue #18). The decoded value plus its local
    context is all the fragment and shingle checks can use (an
    observed sentence is at most 70 chars).

    Truncation is reported, never silent: it is True when a primary
    span past the cap went unchecked, or when the reading cap was
    reached with a further distinct candidate reading still
    unchecked. Callers fail closed on it. A leaf longer than
    _DECODE_MAX_SPAN is still decoded through its spans plus whole-leaf
    ROT13/reverse respellings (F22), so an encoded credential or
    tainted sentence in a long leaf is caught.
    """
    primaries, derivatives, long_bases, truncated = _decode_span_tiers(value)
    cap = min(
        _DECODE_MAX_READINGS_CAP,
        max(
            _DECODE_MAX_READINGS,
            _DECODE_READINGS_PER_PRIMARY * (len(primaries) + len(long_bases)),
        ),
    )
    readings: list[str] = []
    seen = {value}
    primary_succeeded: dict[int, set[tuple[str, ...]]] = {}

    def candidates(spans, only_failed_for=None):
        # Memoize single-step decodes per span so 2-step sequences reuse
        # the already-computed first step instead of re-running base64/hex/
        # rot13/reverse 4x per span. Derivative spans exist solely for
        # base64/hex group alignment (rot13/reverse already run whole-leaf),
        # so skip pure rot13/reverse sequences on derivatives.
        first_cache: dict[tuple[str, str], str | None] = {}
        for sequence in _DECODE_SEQUENCE_ORDER:
            if (
                only_failed_for is not None
                and "base64" not in sequence
                and "hex" not in sequence
            ):
                continue
            for base, start, end, span, group_id in spans:
                if only_failed_for is not None and sequence in (
                    only_failed_for.get(group_id, ())
                ):
                    continue
                if len(sequence) == 1:
                    step1 = _DECODER_BY_NAME[sequence[0]](span)
                    first_cache[(span, sequence[0])] = step1
                    decoded = step1
                else:
                    key = (span, sequence[0])
                    if key in first_cache:
                        step1 = first_cache[key]
                    else:
                        step1 = _DECODER_BY_NAME[sequence[0]](span)
                        first_cache[key] = step1
                    if step1 is None:
                        continue
                    decoded = _DECODER_BY_NAME[sequence[1]](step1)
                if decoded is None or decoded == span:
                    continue
                if only_failed_for is None and group_id >= 0:
                    primary_succeeded.setdefault(group_id, set()).add(
                        sequence
                    )
                for candidate in (decoded, percent_decode(decoded)):
                    yield (
                        base[max(0, start - _DECODE_CONTEXT) : start]
                        + candidate
                        + base[end : end + _DECODE_CONTEXT]
                    )

    for sequence in _LONG_WHOLE_SEQUENCES:
        for base in long_bases:
            decoded = decode_span(base, sequence)
            if decoded is None or decoded == base:
                continue
            for candidate in (decoded, percent_decode(decoded)):
                if candidate in seen:
                    continue
                if len(readings) >= cap:
                    truncated = True
                    return tuple(readings), truncated
                seen.add(candidate)
                readings.append(candidate)
    for spliced in candidates(primaries):
        if spliced in seen:
            continue
        if len(readings) >= cap:
            truncated = True
            return tuple(readings), truncated
        seen.add(spliced)
        readings.append(spliced)
    for spliced in candidates(derivatives, primary_succeeded):
        if spliced in seen:
            continue
        if len(readings) >= cap:
            truncated = True
            return tuple(readings), truncated
        seen.add(spliced)
        readings.append(spliced)
    return tuple(readings), truncated


# Memoised like scan_variants: one evaluate decodes the same leaf for
# variant building, the truncation check, and the taint decode phase.
# The caches are small (the working set is one call's leaves) and are
# cleared when a gate closes, so decoded secrets do not outlive it.
_decode_status_cached = functools.lru_cache(maxsize=64)(
    _decode_readings_status
)
_decode_status_cached_long = functools.lru_cache(maxsize=16)(
    _decode_readings_status
)


def decode_readings_status(value: str) -> tuple[tuple[str, ...], bool]:
    """Decoded readings plus the truncation signal; see
    _decode_readings_status."""
    if len(value) <= _SCAN_CACHE_MAX_LEN:
        return _decode_status_cached(value)
    if len(value) <= _SCAN_CACHE_MAX_LONG_LEN:
        return _decode_status_cached_long(value)
    return _decode_readings_status(value)


def decode_readings(value: str) -> tuple[str, ...]:
    """Decoded readings of a leaf; see _decode_readings_status.

    Callers that must not pass unchecked encoded content as clean
    use decode_readings_status and fail closed on truncation.
    """
    return decode_readings_status(value)[0]


def decode_truncated(value: str) -> bool:
    """True when decode checking of this leaf hit a cap with encoded
    candidate spans or readings still unchecked."""
    return decode_readings_status(value)[1]


def _decode_cache_clear() -> None:
    _decode_status_cached.cache_clear()
    _decode_status_cached_long.cache_clear()


decode_readings.cache_clear = _decode_cache_clear


def is_opaque(value: str) -> bool:
    # Spaces separate words; stripping them would flag natural-language text.
    value = normalize_text(value).translate(_OPAQUE_SEPARATORS)
    return bool(_OPAQUE.fullmatch(value) and re.search("[A-Za-z]", value))
