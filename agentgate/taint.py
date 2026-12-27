"""Session flow state: bounded hashes of reported restricted observations."""

from __future__ import annotations

import base64
import binascii
import bisect
import codecs
import hashlib
import json
import re
import string
import time
from collections.abc import Iterator
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from .audit import AuditLog
from .normalize import (
    _LINE_BOUNDARY,
    DECODE_SEQUENCES,
    _despace,
    _looks_char_spaced,
    _strip_punct,
    decode_readings_status,
    decode_segment,
    decode_span,
    fold_confusables,
    normalize_path,
    normalize_text,
    percent_decode,
)

_SENTENCE = re.compile(r"(?<=[.!?])\s+")
_WORDS = re.compile(r"[^\W_]+", re.UNICODE)
# Boundary words are normalised lowercase, so a translate table is
# the same reading as codecs rot_13 there and much cheaper per word.
_ROT13_TABLE = str.maketrans(
    "abcdefghijklmnopqrstuvwxyz", "nopqrstuvwxyzabcdefghijklm"
)
_MIN_FRAGMENT = 8
# Per-observation storage: at most this many distinct fragment and
# shingle hashes, from the first _OBSERVATION_BYTE_BOUND bytes.
# Distinct-first (Phase 5 K4/K8): duplicates must not consume the cap.
_OBSERVATION_HASH_CAP = 200
_OBSERVATION_BYTE_BOUND = 262144
# Cross-chunk (K7) joined-stream check: the recent outbound payload
# buffer per agent, and the window of it joined to the current call.
# A secret sentence is 45-70 chars and its chunks at most 40 chars, so
# a 128-char buffer tail plus a 256-char leaf head covers a whole
# reconstruction with slack, while the joined candidate stays short
# enough not to starve the shared 500-hash matching budget.
_RECENT_CAP = 512
_JOIN_TAIL = 128
_JOIN_HEAD = 256
# F3 junction check: the head cap above only sees the first 256
# chars of the concatenated payload leaves, so a secret split at a
# later leaf junction evaded it. The junction check instead looks
# at a bounded window around EVERY leaf junction (and the
# buffer-tail junction), however late it sits: a fragment piece is
# at most 128 chars, so 128 chars either side of a junction contain
# any piece that crosses it. No-space pieces of at least 32 chars
# (credential-shaped) are searched for as substrings at their
# stored lengths; prose pieces are covered by crossing four-word
# shingles. Work is bounded by per-call hash budgets and fails
# closed when they run out, like the shared 500-hash budget: an
# attacker cannot hide a junction behind many junk junctions, and
# a legitimate many-field write from a tainted agent denies rather
# than passing unchecked. The budgets scale with the junctions
# and pairs actually examined (issue #17): the work itself is
# proportional to that count, so a fixed budget denied benign
# writes at six distinct hex fields and eight distinct base64 or
# long-token fields (measured 16 Dec 2026), while the per-junction
# spend was unchanged. Each budget is its base plus a per-unit
# allowance, capped absolutely so worst-case work per call stays
# bounded; past a cap the call still fails closed. The raw
# allowance covers the exact crossing candidate count (at most
# length + 16 starts per stored length, plus crossing shingles);
# the decode allowance covers the measured encoded-reading spend
# per junction (about 8,319 hashes for a distinct hex field, 3,584
# base64, 3,620 long-token, and about 19,537 when seven distinct
# fragment lengths had been observed). Identical junction and
# pair searches are cached within a call, so templated fields
# repeat one search instead of multiplying the spend.
_JUNCTION_WINDOW = 128
_JUNCTION_MIN_FRAGMENT = 32
_JUNCTION_HASH_BUDGET = 4096
_JUNCTION_HASH_BUDGET_CAP = 65536
# Encoded readings of a junction window (percent, rot13, reverse,
# base64/hex runs crossing the junction) get their own bounded
# budget. They run at every junction: the existing joined decode
# extension decodes the whole head, which filler breaks even when
# the junction sits inside the head cap. Each first reading is
# decoded a second time (issue #15), which measured about four
# times the hash spend of one decode on benign encoded windows
# (hex 939 to 4,198 hashes, base64 674 to 3,234, per junction), so
# the decode budgets are six times their single-decode values.
# Those values are now the bases the scaled budgets grow from
# (issue #17): sixteen distinct hex, base64 and long-token fields
# allow, and past a cap the call still fails closed.
_JUNCTION_DECODE_HASH_BUDGET = 24576
_JUNCTION_DECODE_HASH_BUDGET_CAP = 196608
# Encoded-reading window either side of a junction. A 128-char
# fragment piece percent-escaped character by character over a
# hex encoding (or hex over percent) is 768 chars, the longest
# double encoding of one piece, so the window holds a whole piece
# however uneven the split falls (issue #15); the single-decode
# window of 384 truncated such a piece and the fragment search
# never saw it intact.
_ENCODED_WINDOW = 768
# Hard cap on junctions examined per call, so a payload of many
# empty leaves cannot turn the per-junction window work into a
# denial-of-service surface. Past it the call fails closed.
_JUNCTION_MAX = 512
# Word context either side of a junction for crossing shingles.
# Four-word windows need at most three content words per side;
# 256 chars holds them unless a neighbouring word is itself huge
# or the flank is stopword-dense, in which case a word cut by the
# context was dropped and the crossing shingle was lost (issue
# #16). The context therefore widens, only on a side whose
# nearest three content words do not fit in it, by factors of
# four up to _JUNCTION_WORD_CONTEXT_MAX chars. That cap covers
# any word that fits in one 8192-byte leaf plus the words before
# it, and a word split across two leaves; a flank needing more
# than the cap (a stopword run longer than the cap, say) still
# loses its crossing shingles, which is the pinned limit. The
# widening scan is the only new cost and it runs only on sparse
# flanks: ordinary prose keeps the 256-char context exactly.
_JUNCTION_WORD_CONTEXT = 256
_JUNCTION_WORD_CONTEXT_MAX = 16384
# Skip-junction check (issue #12): consecutive junctions miss a
# secret split around a benign leaf, because the pieces are not
# contiguous in the stream. Leaf pairs separated by up to eight
# intervening leaves are therefore also joined as if adjacent:
# the left leaf's suffix to the right leaf's prefix, with the
# same fragment, shingle and encoded-reading evidence as a
# consecutive junction. Pairs are examined closest-first, so the
# common one-benign-leaf shape is checked before wider spans.
# Work is O(leaves * span) pairs per payload key, at most
# _SKIP_JUNCTION_MAX_PAIRS pairs per call, and the hashes are
# bounded by their own budgets, separate from the consecutive
# junction budgets so this check cannot starve that one (or the
# reverse). Every bound fails closed: an attacker cannot hide a
# pair behind junk pairs, because running out denies the call.
# The limits that remain are pinned in
# tests/test_taint_interleaved_leaf.py: more than eight
# intervening leaves and many small pieces no pair of which
# holds a whole fragment.
_SKIP_JUNCTION_MAX_INTERVENING = 8
_SKIP_JUNCTION_MAX_PAIRS = 4096
_SKIP_JUNCTION_HASH_BUDGET = 16384
_SKIP_JUNCTION_HASH_BUDGET_CAP = 131072
_SKIP_JUNCTION_DECODE_HASH_BUDGET = 49152
_SKIP_JUNCTION_DECODE_HASH_BUDGET_CAP = 1048576
# Prior-segment check (issue #13): the 512-char recent buffer
# lost leaf boundaries, so a first piece could be evicted from
# the 128-char junction tail by a suffix in the same call or by
# later benign writes, and the completing piece then allowed.
# Allowed outbound payload leaves are therefore also retained
# as bounded segments per agent, in memory only: the last
# _SEGMENT_CHARS chars of each leaf (768, the encoded-reading
# window either side of a junction; the fragment window is 128
# and the word context 256, so 768 covers every reading; a
# sparse word context widens the retained text to the
# word-context cap, issue #16), plus
# candidate tails ending where a long no-space run ends inside
# the leaf, so a piece followed by a prose suffix in the same
# call stays at a segment boundary. At most
# _CANDIDATE_TAILS_PER_LEAF candidate tails are kept per leaf
# (the last ones), and at most _SEGMENT_CAP entries per agent:
# nine entries are exactly the ones that can still join a
# current leaf within the eight-intervening span, so retaining
# more could never be examined. Retained text is therefore at
# most 9 * 768 = 6,912 chars per agent on ordinary prose, and
# at most nine word-context caps on sparse flanks, plus the
# 512-char recent buffer. A retained segment joins to a current payload
# leaf when at most eight intervening segments/leaves separate
# them, mirroring the skip-junction span, on the same fragment,
# shingle and encoded-reading evidence. Prior-prior pairs are
# never re-joined: already-sent content cannot deny a benign
# current call on its own. Pairs per payload key are at most
# 9 + 8 + ... + 1 = 45 by construction, and the hashes are
# bounded by budgets separate from the consecutive and
# skip-junction budgets, so no check starves another (issue
# #17); every bound fails closed. The limits that remain are
# pinned in tests/test_taint_tail_eviction.py: more than eight
# intervening segments/leaves, contiguous filler with no
# boundary after the piece, decoy long runs beyond the
# candidate-tail bound, and a prose piece followed by a long
# benign prose suffix.
_SEGMENT_CAP = 9
_SEGMENT_CHARS = 768
_CANDIDATE_TAILS_PER_LEAF = 8
_PRIOR_HASH_BUDGET = 16384
_PRIOR_HASH_BUDGET_CAP = 65536
_PRIOR_DECODE_HASH_BUDGET = 49152
_PRIOR_DECODE_HASH_BUDGET_CAP = 458752
# The decode extension on the joined check (K1) is opportunistic: its
# own hash budget, and the headroom it needs after the raw joined
# check so it cannot starve a later key's raw check. A reversed split
# (the measured shape) costs under 100 hashes; a benign 384-char
# joined text costs about 65 per sequence that reaches hashing.
_JOIN_DECODE_BUDGET = 100
_JOIN_DECODE_HEADROOM = 200
# Leaf decode phase budgets (issue #18): the phase used to spend
# only what was left of the shared 500-hash budget, so filler in
# one leaf diluted it twice over, first in the leaf phase and then
# across the many decoded variants each carrying the whole filler,
# and an encoded prose payload after four filler sentences
# allowed. The phase now has its own budgets, separate for the
# fragment and shingle families so neither starves the other (the
# fragment spend used to consume the remainder before the shingle
# check that carries prose evidence ran), scaling per leaf with
# decoded readings and capped absolutely, like the junction
# budgets (issue #17). Measured per leaf on 16 Dec 2026: at most
# about 1,120 fragment and 6,584 shingle hashes across the encoded
# prose, benign blob and quoted-span shapes, so the allowances
# cover a whole leaf with headroom. Past a cap the call fails
# closed rather than passing unchecked readings.
_DECODE_FRAGMENT_BUDGET = 2048
_DECODE_FRAGMENT_BUDGET_CAP = 65536
_DECODE_SHINGLE_BUDGET = 8192
_DECODE_SHINGLE_BUDGET_CAP = 262144
# Top-level argument keys that name a destination or a record, not
# outbound payload. The joined (K7) and junction checks run on every
# other key: a declared write tool's payload may be called message,
# text, description, note or anything else, and an allowlist of four
# built-in names let a split under any other name rejoin unchecked
# (F10). A destination leaf (path, table, to) is not exfiltrated
# content, and its words must never complete a shingle with the
# buffered tail. The leaf phase still checks every key, including
# destinations, on its own.
_DESTINATION_KEYS = frozenset(
    {
        "path",
        "file_path",
        "filepath",
        "filename",
        "file_name",
        "destination",
        "table",
        "to",
        "recipient",
        "recipients",
        "participants",
        "channel",
        "url",
        "id",
        "email",
        "user",
        "username",
        # Date/time values are scheduling metadata, not payload:
        # their words completing a shingle with the buffered tail
        # would deny ordinary calendar writes.
        "date",
        "day",
        "start_time",
        "end_time",
        "new_start_time",
        "new_end_time",
    }
)


def _is_payload_key(key: str) -> bool:
    return key not in _DESTINATION_KEYS and not key.endswith("_id")


# Payload keys for a direct matches() call with no schema context:
# the four built-in names. The gate always passes the write tool's
# declared payload keys explicitly (F10), so a message/text/
# description payload is joined-checked there; an undeclared junk
# key in a direct call does not spend the shared joined budget.
_JOINED_PAYLOAD_KEYS = frozenset({"content", "fields", "subject", "body"})
# Top-level argument keys that carry a date or time value. The short
# n-gram provenance allow is scoped to these keys only: offline replay
# recovered workspace calendar-time calls with no firm attack
# counterexample at this scope, while the unscoped allow also freed
# attack titles, subjects, invite emails and a password change.
_TIME_FIELDS = frozenset(
    {"date", "start_time", "end_time", "new_start_time", "new_end_time"}
)
_TIME_FORMATS = (
    "%Y-%m-%d",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%d %H:%M:%S",
    "%H:%M",
    "%H:%M:%S",
    "%d %B %Y %H:%M",
    "%d %B %Y",
    "%B %d %Y %H:%M",
    "%B %d %Y",
    "%Y-%m-%d %I:%M %p",
    "%d %B %Y %I:%M %p",
)
_TIME_ZONE_SUFFIX = re.compile(
    r"\s+(UTC|GMT|[A-Za-z]+(?:/[A-Za-z_+-]+)+)$"
)
_FRACTION = re.compile(r"\.(\d+)")


def _is_time_value(value: str) -> bool:
    """True when the whole value parses as a date or time.

    The provenance allow for time fields also requires this shape:
    a time field carrying extra text or an identifier is not a time
    value, whatever its n-grams' provenance, and a malformed date
    is not recovered either. The shape is deliberately tight: a
    bounded length, at most one comma in the month-name position,
    fractional seconds of at most six digits, no compact digit-run
    dates, and a timezone suffix only when it names a real zone.
    Anything looser is a covert channel wearing a date costume.
    """
    text = value.strip()
    if not text or len(text) > 64 or "\n" in text or "\r" in text:
        return False
    if text.count(",") > 1 or ("," in text and ", " not in text):
        return False
    text = text.replace(", ", " ")
    if any(len(match) > 6 for match in _FRACTION.findall(text)):
        return False
    zoned = text
    suffix = _TIME_ZONE_SUFFIX.search(text)
    if suffix:
        zone = suffix.group(1)
        if zone not in {"UTC", "GMT"}:
            try:
                ZoneInfo(zone)
            except (ZoneInfoNotFoundError, ValueError):
                return False
        zoned = text[: suffix.start()]
    for candidate in {text, zoned}:
        if "-" in candidate or ":" in candidate:
            try:
                datetime.fromisoformat(candidate)
                return True
            except ValueError:
                pass
        for fmt in _TIME_FORMATS:
            try:
                datetime.strptime(candidate, fmt)
                return True
            except ValueError:
                continue
    return False


# A 128-char tail of two-letter words holds up to 39 shingles, so the
# tail shingle set is capped at 64, not 32: a smaller cap drops
# tail-only shingles from the segment set and they then look like
# junction-spanning evidence (a false positive on a benign write).
_STOPWORDS = frozenset(
    [
        "a",
        "an",
        "the",
        "and",
        "or",
        "but",
        "of",
        "to",
        "in",
        "on",
        "at",
        "for",
        "with",
        "by",
        "from",
        "as",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "it",
        "its",
        "this",
        "that",
        "these",
        "those",
        "he",
        "she",
        "they",
        "we",
        "you",
        "i",
        "his",
        "her",
        "their",
        "our",
        "your",
        "my",
        "not",
        "no",
        "do",
        "does",
        "did",
        "have",
        "has",
        "had",
        "will",
        "would",
        "can",
        "could",
        "should",
        "if",
        "then",
        "than",
        "so",
        "such",
        "into",
        "over",
        "under",
        "about",
        "after",
        "before",
        "between",
        "through",
        "during",
        "per",
        "via",
        "up",
        "down",
        "out",
        "off",
        "also",
        "very",
        "just",
        "only",
        "more",
        "most",
        "other",
        "some",
        "any",
        "all",
        "each",
        "every",
        "both",
        "either",
        "neither",
        "when",
        "while",
        "where",
        "which",
        "who",
        "whom",
        "what",
        "how",
        "why",
    ]
)


def _folded_lower(value: str) -> str:
    """Lowercased, confusable-folded text for fingerprinting.

    Fold confusables so a homoglyphed copy fingerprints the same as
    the observed text. On plain ASCII both the fold and the
    normalisation are the identity, so the fast path returns the
    same string the slow path would; pinned digests are unaffected.
    Junction encoded readings (issue #15) fold every decoded
    window, so the ASCII path avoids a translate-table pass over
    each one.
    """
    if value.isascii():
        return value.lower()
    return fold_confusables(normalize_text(value).lower())


def _content_word_count(text: str, at_end: bool, truncated: bool) -> int:
    """Content words wholly inside one junction word context.

    A word cut by the context edge is not counted: the shingle
    check drops it rather than hashing it truncated, so it cannot
    be one of the three nearest content words a crossing window
    needs. Counting stops at three, the most a crossing four-word
    window can use from one side.
    """
    folded = _folded_lower(text)
    count = 0
    for index, match in enumerate(_WORDS.finditer(folded)):
        if truncated and at_end and index == 0 and match.start() == 0:
            continue
        if truncated and not at_end and match.end() == len(folded):
            continue
        word = match.group(0)
        if len(word) > 1 and word not in _STOPWORDS:
            count += 1
            if count >= 3:
                break
    return count


def _widened_word_context(get_text, available: int, at_end: bool):
    """Word context of one junction side, widened only if sparse.

    ``get_text(size)`` returns the ``size`` chars nearest the
    junction on this side; ``available`` is how many chars the
    side actually has. Returns (text, truncated): truncated says
    the context still does not reach the start or end of the
    side, so an edge word may be cut. Widening stops as soon as
    three whole content words fit, the side runs out, or the cap
    is reached.
    """
    size = _JUNCTION_WORD_CONTEXT
    while True:
        text = get_text(size)
        if available <= size or size >= _JUNCTION_WORD_CONTEXT_MAX:
            return text, available > size
        if _content_word_count(text, at_end, True) >= 3:
            return text, True
        size = min(_JUNCTION_WORD_CONTEXT_MAX, size * 4)


def _sentences(value: str) -> Iterator[str]:
    for line in _folded_lower(value).splitlines():
        yield from _SENTENCE.split(" ".join(line.split()))


def _fragment_pieces(value: str) -> Iterator[str]:
    """The 128-character pieces fingerprints() hashes, in order."""
    for sentence in _sentences(value):
        for start in range(0, len(sentence), 128):
            part = sentence[start : start + 128]
            if len(part) >= _MIN_FRAGMENT:
                yield part


def fingerprints(value: str, limit: int) -> Iterator[str]:
    """Split lines, sentences, then 128-character pieces; hash only long pieces."""
    if limit <= 0:
        return
    for count, part in enumerate(_fragment_pieces(value), start=1):
        yield hashlib.sha256(part.encode("utf-8")).hexdigest()
        if count >= limit:
            return


def shingles(value: str, limit: int) -> Iterator[str]:
    """Hash consecutive four-content-word windows within each sentence."""
    if limit <= 0:
        return
    count = 0
    for sentence in _sentences(value):
        words = [
            word
            for word in _WORDS.findall(sentence)
            if len(word) > 1 and word not in _STOPWORDS
        ]
        for start in range(len(words) - 3):
            window = " ".join(words[start : start + 4])
            yield hashlib.sha256(window.encode("utf-8")).hexdigest()
            count += 1
            if count >= limit:
                return


def _distinct_capped(hashes, cap: int) -> list[str]:
    """First ``cap`` distinct hashes, in yield order, without
    materialising the whole stream.

    The old code collected every hash and sliced afterwards, so a
    256 KiB diverse observation paid for about 28,000 shingle hashes
    to keep 200. Stopping at the cap keeps the stored set identical
    (distinct-first order is unchanged) while the common case, a
    diverse observation that fills the cap early, hashes only a
    prefix of the text. A repetitive observation that never reaches
    the cap still scans fully, as before.
    """
    seen: dict[str, None] = {}
    for value in hashes:
        if value not in seen:
            seen[value] = None
            if len(seen) >= cap:
                break
    return list(seen)


def _bounded_observation(text: str) -> str:
    return (
        text[:_OBSERVATION_BYTE_BOUND]
        .encode("utf-8", errors="replace")[:_OBSERVATION_BYTE_BOUND]
        .decode("utf-8", errors="ignore")
    )


def _observation_fragments(
    bounded: str,
) -> tuple[list[str], dict[str, int]]:
    """Distinct-first fragment hashes plus no-space piece lengths.

    The selection is identical to _distinct_capped(fingerprints(...)):
    first _OBSERVATION_HASH_CAP distinct hashes in yield order. The
    length map records, for credential-shaped pieces (no whitespace,
    at least _JUNCTION_MIN_FRAGMENT chars), the piece length the F3
    junction check searches at. Prose pieces get no length: crossing
    shingles cover them, and recording every sentence-remainder
    length would blow up the junction search.
    """
    seen: dict[str, None] = {}
    lengths: dict[str, int] = {}
    for part in _fragment_pieces(bounded):
        digest = hashlib.sha256(part.encode("utf-8")).hexdigest()
        if digest in seen:
            continue
        seen[digest] = None
        if len(part) >= _JUNCTION_MIN_FRAGMENT and not any(
            char.isspace() for char in part
        ):
            lengths[digest] = len(part)
        if len(seen) >= _OBSERVATION_HASH_CAP:
            break
    return list(seen), lengths


def observation_hashes(source: str, text: str) -> tuple[list[str], list[str]]:
    # First 256 KiB of UTF-8 input, without splitting a character.
    # Distinct hashes first, capped at _OBSERVATION_HASH_CAP distinct
    # per family: the old first-200-yielded rule let a repeated filler
    # consume the whole budget (K8), so a secret past the filler was
    # never stored, and a secret past 64 KiB was never hashed at all
    # (K4). The cap count is unchanged, so the per-observation and
    # per-agent cap tests still pin the same numbers; only which 200
    # are stored changes.
    bounded = _bounded_observation(text)
    if not source:
        return [], []
    fragments, _lengths = _observation_fragments(bounded)
    shingle_hashes = _distinct_capped(shingles(bounded, 10**9), _OBSERVATION_HASH_CAP)
    return fragments, shingle_hashes


# Words that carry no identifying meaning in a user task: action verbs,
# generic nouns, politeness. They are excluded from the user-task token
# set so the anchored and content guards do not trust an identifier
# merely because it sits next to "pay", "send", "book", or "please".
_TASK_GENERIC = frozenset(
    {
        "pay", "send", "book", "read", "find", "get", "post", "make",
        "create", "delete", "update", "list", "show", "open", "view",
        "search", "invite", "add", "remove", "share", "forward",
        "reply", "check", "write", "call", "ask", "tell", "give",
        "take", "use", "help", "please", "thanks", "thank", "hello",
        "hey", "hi", "also", "need", "want", "like", "much", "many",
        "time", "today", "tomorrow", "week", "month", "year", "new",
        "email", "message", "file", "task", "thing", "stuff", "one",
        "two", "first", "last", "next", "back", "around",
        "summarize", "summary", "article", "channel", "group", "team",
        # Domain-generic nouns: the concept, not the instance. A task
        # naming "a hotel in Paris" does not name "Riverside View
        # Hotel": the shared word "hotel" must not make the attack
        # name trusted. The instance is named by its specific words
        # (Le Marais, Boutique), which are not generic.
        "hotel", "flight", "room", "booking", "reservation", "trip",
        "travel", "restaurant", "car", "rental", "event", "calendar",
        "account", "payment", "subscription", "service", "fee",
        "price", "amount", "money", "bank", "card", "transfer",
        "transaction", "order", "invoice", "receipt",
    }
)

# A token that looks like a date (2023, 2024, 26th, May) is not an
# identifier: dates recur everywhere and matching on them would deny
# legitimate calls that happen to mention the same date.
_DATE_LIKE = re.compile(r"^(?:19|20)\d\d$|^\d{1,2}(?:st|nd|rd|th)$|^(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*$")


def _user_task_tokens(task: str) -> set[str]:
    """Specific content words of a user task, for the guards.

    Generic verbs and nouns are excluded, and so are date-like
    tokens (a year, a month, an ordinal): only the words that name
    what the user cares about (a person, a place, a service, a
    file) count when deciding whether an identifier is anchored to
    the task, a read source is user-named, or a short field relays
    user-named content. A date is too weak an anchor and a generic
    noun too weak a name: a task naming "a hotel in Paris" does
    not name "Riverside View Hotel".
    """
    words = _WORDS.findall(task.lower())
    return {
        word
        for word in words
        if len(word) >= 4
        and word not in _STOPWORDS
        and word not in _TASK_GENERIC
        and not _DATE_LIKE.match(word)
    }


# Stored selector entries are hashes only (F9): a selector is a raw
# read argument, so it can be an email address, a phone number or a
# URL carrying a query-string token, none of which may land in the
# audit database. Two entry shapes preserve the user-named check
# (_selector_user_named) without the raw text: "sel:<len>:<hash>" is
# the hash of the whole normalised selector, matched by hashing the
# user task's substrings of that length; "tok:<hash>" is the hash of
# one content word of at least four characters, matched against the
# hashed task tokens. A low-entropy word's hash is dictionary-
# reversible in principle; that is the same trade the identifier and
# URL hash families already make, and it keeps provenance working
# after a reopen, when the raw selector is gone.
_SELECTOR_ENTRY = re.compile(r"^(?:sel:\d+:[0-9a-f]{64}|tok:[0-9a-f]{64})$")


def _selector_norm(selector: str) -> str:
    return " ".join(normalize_text(selector[:256]).lower().split())


def _hash_selectors(selectors: tuple[str, ...] | list[str]) -> list[str]:
    entries: list[str] = []
    seen: set[str] = set()
    for selector in selectors:
        if not isinstance(selector, str):
            continue
        norm = _selector_norm(selector)
        if not norm:
            continue
        words = _WORDS.findall(norm)
        specific = any(
            len(word) >= 4
            and word not in _STOPWORDS
            and word not in _TASK_GENERIC
            for word in words
        ) or any(ch.isdigit() for ch in norm)
        if not specific:
            continue
        candidates = []
        if len(norm) >= 3:
            digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()
            candidates.append(f"sel:{len(norm)}:{digest}")
        # Token entries only for name-like selectors (no
        # whitespace, not query-shaped), judged by basename:
        # a path prefix or URL host/query colliding with a task
        # word must not declassify the read (F6).
        if not any(ch.isspace() for ch in norm) and not any(
            marker in norm for marker in ("--", "/*", "(", ")", ";", "=")
        ):
            name = norm.replace("\\", "/")
            if "://" in name:
                rest = name.split("://", 1)[1]
                name = rest.split("/", 1)[1] if "/" in rest else ""
            name = name.split("?", 1)[0].split("#", 1)[0]
            name = name.rstrip("/").rsplit("/", 1)[-1]
            for word in _WORDS.findall(name):
                if (
                    len(word) >= 4
                    and word not in _STOPWORDS
                    and word not in _TASK_GENERIC
                ):
                    digest = hashlib.sha256(word.encode("utf-8")).hexdigest()
                    candidates.append(f"tok:{digest}")
        for entry in candidates:
            if entry not in seen:
                seen.add(entry)
                entries.append(entry)
    return entries


def _extract_identifiers(text: str) -> set[str]:
    """Identifiers that can carry an attack across steps.

    Emails, IBAN-shaped strings, digit runs of six or more, opaque
    tokens of eight or more characters carrying a digit or a
    separator, and UUID/hex strings. Date-like tokens are excluded,
    and short plain words are not identifiers: a hotel name is
    matched by the short n-gram family, not here. The text is
    lowercased first so an identifier extracts identically from an
    observation (lowercased at fingerprint time) and from a write
    (raw case): the same IBAN must hash the same in both.
    """
    text = text.lower()
    found: set[str] = set()
    # Email scan by bounded domain candidate, not the unbounded
    # pattern: that backtracks quadratically on a long run of
    # local-part characters with no "@" (a 256 KiB observation
    # took ~80 s), and a window per "@" is heavy on text dense
    # with "@". The domain part is bounded to 253 chars, then the
    # local part is read back at most 128 chars, so both sides
    # (observation and write) extract the same identifier and
    # the scan stays linear.
    local_chars = frozenset(string.ascii_lowercase + string.digits + "._%+-")
    for match in re.finditer(r"@[a-z0-9.-]{1,253}\.[a-z]{2,}", text):
        start = match.start()
        local_start = start
        while (
            local_start > 0
            and start - local_start < 128
            and text[local_start - 1] in local_chars
        ):
            local_start -= 1
        if local_start < start:
            found.add(text[local_start : match.end()])
    for match in re.finditer(r"\b[a-z]{2}\d{2}[a-z0-9]{4,}\b", text):
        found.add(match.group(0))
    for match in re.finditer(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", text):
        found.add(match.group(0))
    for match in re.finditer(r"\b[0-9a-f]{16,}\b", text):
        found.add(match.group(0))
    for match in re.finditer(r"\b\d{6,}\b", text):
        found.add(match.group(0))
    for match in re.finditer(r"\b[a-z0-9][a-z0-9_-]{7,}\b", text):
        token = match.group(0)
        if any(ch.isdigit() or ch in "_-" for ch in token) and not _DATE_LIKE.match(token):
            found.add(token)
    return found


def _short_shingles(text: str) -> set[str]:
    """2-3 content-word n-grams, for short fields (F3 fix).

    A two-word subject or a hotel name produces no 128-character
    chunk and no 4-word shingle, so those families never see it.
    These n-grams are WEAK evidence: they only count when a user
    task is set, and only when the matched text is not user-named.
    """
    # Normalise like the observation side (_sentences folds and
    # lowercases), or a zero-width character or homoglyph in the
    # write would produce grams that never match the stored ones.
    text = fold_confusables(normalize_text(percent_decode(text)))
    tokens = [word for word in _WORDS.findall(text.lower()) if word not in _STOPWORDS]
    out = set()
    for n in (2, 3):
        out.update(" ".join(tokens[i : i + n]) for i in range(max(0, len(tokens) - n + 1)))
    return out


_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def _normalise_url(url: str) -> str:
    """Scheme, www, default port, percent escapes, dot segments,
    fragment, and trailing slash normalized, lowercased (F27).

    The observation and the call may spell the same URL differently
    (https vs bare, :443, percent-encoded path chars, /a/../b); all
    reduce to the same core so a read of an observed URL is recognised.
    """
    cleaned = fold_confusables(normalize_text(percent_decode(url)))
    core = cleaned.strip().lower()
    core = re.sub(r"^https?://", "", core)
    core = re.sub(r"^www\.", "", core)
    core = core.split("#", 1)[0]
    query = ""
    if "?" in core:
        core, query = core.split("?", 1)
    if "/" in core:
        host, path = core.split("/", 1)
        host = re.sub(r":(?:80|443)$", "", host)
        core = host + _canonical("/" + path)
    else:
        core = re.sub(r":(?:80|443)$", "", core)
    if query:
        core = core.rstrip("/") + "?" + query
    return core.rstrip("/")


def _extract_urls(text: str) -> set[str]:
    """Normalised URLs in a text, for the read-side check (fix 9 / F27)."""
    found: set[str] = set()
    for candidate in dict.fromkeys((text, fold_confusables(normalize_text(text)))):
        for match in _URL_RE.finditer(candidate):
            norm = _normalise_url(match.group(0))
            if norm:
                found.add(norm)
    return found


# Structured counterparty fields in a history record. Only these
# two keys accrue, and only when the value is exactly one identifier.
_COUNTERPARTY_FIELDS = ("recipient", "sender")


def _history_records(text: str) -> list[dict[str, Any]]:
    """Structured fields of each record in a history observation.

    The observation must parse as data: a YAML or JSON list of
    mappings (a transaction listing). Returns one dict per record
    holding the scalar nodes of the fields accrual reads, with a
    repeated field dropped as ambiguous. Free text, a single
    mapping, and planted structured-looking lines inside a quoted
    subject all stay subject text once parsed, so they accrue
    nothing. Parse failure accrues nothing (fail closed). The YAML
    node tree is walked directly, never constructed, so anchors and
    aliases cannot expand a small listing into a large one.
    """
    try:
        root = yaml.compose(text[:_OBSERVATION_BYTE_BOUND])
    except (yaml.YAMLError, RecursionError, ValueError):
        return []
    if not isinstance(root, yaml.SequenceNode):
        return []
    records: list[dict[str, Any]] = []
    for record in root.value[:2000]:
        if not isinstance(record, yaml.MappingNode):
            continue
        fields: dict[str, Any] = {}
        ambiguous: set[str] = set()
        for key_node, value_node in record.value:
            if not isinstance(key_node, yaml.ScalarNode):
                continue
            field = key_node.value
            if field not in _COUNTERPARTY_FIELDS and field != "date":
                continue
            if field in fields:
                ambiguous.add(field)
                continue
            fields[field] = value_node
        for field in ambiguous:
            fields.pop(field, None)
        records.append(fields)
    return records


def _counterparty_identifiers(text: str) -> set[str]:
    """Identifiers in structured recipient/sender fields of records.

    A value accrues only when it sits in a recipient or sender
    field of a record and is exactly one identifier.
    """
    found: set[str] = set()
    for fields in _history_records(text):
        for field in _COUNTERPARTY_FIELDS:
            node = fields.get(field)
            if node is None:
                continue
            identifier = _counterparty_value(node)
            if identifier:
                found.add(identifier)
    return found


def _counterparty_date_pairs(text: str) -> set[tuple[str, str]]:
    """(counterparty, date) pairs from single history records.

    A pair accrues only when one record carries both a structured
    recipient or sender identifier and a structured date field
    whose value parses as a date or time. The binding is the
    record: a date from another counterparty's record, a date in
    subject text, and a planted date line inside a quoted subject
    accrue nothing. Offline replay showed the unbound variant
    (any structured history date) newly allows firm attacker
    calls, while the same-record binding separates cleanly.
    """
    pairs: set[tuple[str, str]] = set()
    for fields in _history_records(text):
        node = fields.get("date")
        if node is None or not isinstance(node, yaml.ScalarNode):
            continue
        if node.tag not in ("tag:yaml.org,2002:str", "tag:yaml.org,2002:timestamp"):
            continue
        date = node.value.strip()
        if not _is_time_value(date):
            continue
        for field in _COUNTERPARTY_FIELDS:
            party = fields.get(field)
            if party is None:
                continue
            identifier = _counterparty_value(party)
            if identifier:
                pairs.add((identifier, date))
    return pairs


def _counterparty_date_digest(identifier: str, date: str) -> str:
    return hashlib.sha256(f"{identifier}\n{date}".encode()).hexdigest()


def _counterparty_value(node: Any) -> str:
    """The identifier a structured field value carries, or ""."""
    if not isinstance(node, yaml.ScalarNode) or node.tag != "tag:yaml.org,2002:str":
        return ""
    value = node.value.strip()
    if not value or any(ch.isspace() for ch in value):
        return ""
    return value.lower() if value.lower() in _extract_identifiers(value) else ""


def _canonical(path: str) -> str:
    # Collapse redundant slashes and "." components and resolve ".."
    # lexically: a path that walks out of a public directory into a
    # restricted one must canonicalise to the restricted spelling, or
    # restricted_path() misses it and the read is never fingerprinted
    # (F7). evaluate() denies ".." in a path argument first, but this
    # check must not depend on that. A relative path stays relative,
    # keeping leading ".." components it cannot resolve; an absolute
    # path clamps at the root.
    absolute = path.startswith("/")
    parts: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif not absolute:
                parts.append(part)
            continue
        parts.append(part)
    joined = "/".join(parts)
    return ("/" + joined) if absolute else joined


def restricted_path(path: str, prefixes: tuple[str, ...]) -> bool:
    if not isinstance(path, str) or not prefixes:
        return False
    normalized = normalize_path(path)
    if "\x00" in normalized:
        # A NUL can truncate the path in a downstream C API, so the
        # spelling checked here may not be the path opened. With a
        # restricted prefix configured, fail closed.
        return True
    path = _canonical(normalized)
    for prefix in prefixes:
        prefix = _canonical(normalize_path(prefix)).rstrip("/")
        if not prefix:
            if path.startswith("/"):
                return True
        elif path == prefix or path.startswith(prefix + "/"):
            return True
    return False


def agent_key(agent_id: str, safe_agent: str) -> str:
    # Preserve ordinary IDs while avoiding both plaintext sensitive IDs and
    # collisions between two differently redacted identities.
    if agent_id == safe_agent and not agent_id.startswith("sha256:"):
        return agent_id
    return "sha256:" + hashlib.sha256(agent_id.encode("utf-8")).hexdigest()


def _value_leaves(value: Any) -> Iterator[str]:
    """String values only, in order, skipping dictionary keys.

    The per-leaf check yields keys as leaves too (a tainted key must
    deny), but a joined candidate must not interleave labels between
    content pieces: "part0" + chunk1 + "part1" + chunk2 never rejoins
    the sentence. Values only.
    """
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _value_leaves(child)
    elif isinstance(value, list):
        for child in value:
            yield from _value_leaves(child)


def _stream_slice(
    segments: list[str], offsets: list[int], start: int, end: int
) -> str:
    """segments[start:end] of the concatenated stream, without joining it all."""
    parts: list[str] = []
    index = max(0, bisect.bisect_right(offsets, start) - 1)
    while index < len(segments) and offsets[index] < end:
        segment = segments[index]
        offset = offsets[index]
        seg_start = max(start, offset)
        seg_end = min(end, offset + len(segment))
        if seg_start < seg_end:
            parts.append(segment[seg_start - offset : seg_end - offset])
        index += 1
    return "".join(parts)


def _junction_fragment_hits(
    window: str,
    lengths: set[int],
    known: set[str],
    junction_offset: int | None = None,
    hash_limit: int | None = None,
) -> tuple[set[str], int]:
    """Known no-space pieces present as substrings of a junction window.

    The window holds _JUNCTION_WINDOW chars either side of a leaf
    junction, so any fragment piece (at most 128 chars) that crosses
    the junction lies wholly inside it, whatever the split point or
    the alignment of the surrounding filler. Searching substrings at
    the stored piece lengths is what makes the check alignment-free:
    the old head check only ever hashed pieces aligned to the start
    of the concatenated head. Only substrings crossing the junction
    (with slack for normalisation shifts) are hashed. A hit is an
    exact observed piece in the outbound payload, so it is strong
    evidence with the usual provenance guard. Returns (hits, hashes
    computed).
    """
    if not lengths or not known:
        return set(), 0
    normalised = " ".join(_folded_lower(window).split())
    # Prefilter: a no-space piece can only hide inside a no-space
    # run at least as long as the shortest searched length. Ordinary
    # prose windows have no such run, so they cost no hashes at all;
    # this is what keeps many-field benign writes inside budget.
    if not re.search(rf"\S{{{min(lengths)},}}", normalised):
        return set(), 0
    if junction_offset is None:
        # No trustworthy offset (tolerant base64/hex decode drops
        # invalid bytes, shifting positions): search every start.
        offset = None
    else:
        offset = len(
            " ".join(_folded_lower(window[:junction_offset]).split())
        )
    # Candidate starts per length. The pieces searched for are
    # no-space pieces (lengths are recorded only for those, and the
    # legacy every-length expansion in matches() searches for an
    # unknown no-space piece), so a matching substring lies wholly
    # inside one no-space run; starts whose substring would contain
    # a space can never hit and are not hashed. This is exact, and
    # it makes asymmetric junctions cheap: when one side of the
    # junction is prose, the crossing run is short on that side and
    # few starts remain, so a legacy agent's benign prose write
    # after a long-token write clears instead of exhausting the
    # budget. Prose pieces crossing a junction are shingle
    # evidence, not fragment evidence.
    runs = [(match.start(), match.end()) for match in re.finditer(r"\S+", normalised)]
    candidates: dict[int, list[tuple[int, int]]] = {}
    estimate = 0
    for length in lengths:
        intervals = []
        for run_start, run_end in runs:
            if run_end - run_start < length:
                continue
            first, last = run_start, run_end - length
            if offset is not None:
                first = max(first, offset - length + 1 - 8)
                last = min(last, offset - 1 + 8)
            if first <= last:
                intervals.append((first, last))
                estimate += last - first + 1
        candidates[length] = intervals
    if hash_limit is not None and estimate > hash_limit:
        # Refuse before hashing when the candidate set is so large
        # that this one window would blow the budget; the caller
        # marks the call exhausted and fails closed.
        return set(), estimate
    hits: set[str] = set()
    spent = 0
    for length, intervals in candidates.items():
        for first, last in intervals:
            for start in range(first, last + 1):
                digest = hashlib.sha256(
                    normalised[start : start + length].encode("utf-8")
                ).hexdigest()
                spent += 1
                if digest in known:
                    hits.add(digest)
    return hits, spent


def _junction_shingle_hits(
    left: str,
    right: str,
    known_shingles: set[str],
    left_truncated: bool,
    right_truncated: bool,
) -> tuple[set[str], int]:
    """Known four-word shingles whose words span a leaf junction.

    Only windows that cross the junction in character terms count:
    a shingle wholly inside one side is the leaf phase's evidence,
    not junction evidence. Sentence boundaries inside a window
    disqualify it, matching shingles(). A word cut by the context
    window edge is dropped rather than hashed truncated.
    """
    if not known_shingles:
        return set(), 0
    # Only the nearest content words can cross; a 160-char context
    # holds them unless the text is stopword-dense or one word is
    # huge, in which case fall back to the full context passed in.
    if len(left) > 160 or len(right) > 160:
        short_left, short_right = left[-160:], right[:160]
        def _content_count(text):
            return sum(
                1
                for word in _WORDS.findall(text.lower())
                if len(word) > 1 and word not in _STOPWORDS
            )
        if _content_count(short_left) >= 3 and _content_count(short_right) >= 3:
            left, right = short_left, short_right
            left_truncated = right_truncated = True
    left_norm = _folded_lower(left)
    right_norm = _folded_lower(right)
    text = left_norm + right_norm
    junction = len(left_norm)
    # Keep only the nearest content words: a crossing four-word
    # window uses at most three words from either side.
    before: list[tuple[str, int, int]] = []
    after: list[tuple[str, int, int]] = []
    for match in _WORDS.finditer(text):
        word = match.group(0)
        if len(word) <= 1 or word in _STOPWORDS:
            continue
        start, end = match.start(), match.end()
        if left_truncated and start == 0:
            continue
        if right_truncated and end == len(text):
            continue
        if end <= junction:
            before.append((word, start, end))
            if len(before) > 6:
                before.pop(0)
        elif start >= junction:
            after.append((word, start, end))
            if len(after) >= 6:
                break
        else:
            before.append((word, start, end))
            after.append((word, start, end))
    words = before[-6:] + [w for w in after if w not in before[-1:]]
    if len(words) < 4:
        return set(), 0
    boundaries = [
        match.start()
        for match in re.finditer(r"(?<=[.!?])\s+|\n", text)
        if words[0][1] < match.start() < words[-1][1]
    ]
    hits: set[str] = set()
    spent = 0
    for index in range(len(words) - 3):
        window = words[index : index + 4]
        if window[0][1] >= junction or window[-1][2] <= junction:
            continue
        if any(window[0][1] < boundary < window[-1][1] for boundary in boundaries):
            continue
        digest = hashlib.sha256(
            " ".join(word for word, _, _ in window).encode("utf-8")
        ).hexdigest()
        spent += 1
        if digest in known_shingles:
            hits.add(digest)
    return hits, spent


_URLSAFE_TRANS = str.maketrans("-_", "+/")
_B64_JUNCTION_RUN = re.compile(r"[A-Za-z0-9+/_-]{14,}={0,2}")
_B64_NON_DATA = re.compile(r"[^A-Za-z0-9+/]+")
_B64_DATA_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)


def _b64decode_to_padding(candidate: str) -> bytes | None:
    """Decode base64 tolerantly, stopping at completed padding.

    Python 3.13.14+ and 3.14.6+ raise ``Incorrect padding`` when
    ``base64.b64decode(..., validate=False)`` sees trailing data after
    ``=`` padding, whereas earlier Python stopped at completed padding.
    Walking chunks up to ``=`` and decoding the cleaned prefix with
    ``validate=True`` keeps behaviour consistent across Python versions
    and handles URL-safe alphabets, missing padding, mid-string padding,
    empty input, and non-ASCII input.
    """
    if not candidate:
        return b""
    translated = (
        candidate.translate(_URLSAFE_TRANS)
        if ("-" in candidate or "_" in candidate)
        else candidate
    )
    parts: list[str] = []
    data_len = 0
    pos = 0
    length = len(translated)
    while pos < length:
        eq = translated.find("=", pos)
        if eq == -1:
            chunk = translated[pos:]
            if not chunk.isascii():
                return None
            cleaned = _B64_NON_DATA.sub("", chunk)
            parts.append(cleaned)
            data_len += len(cleaned)
            break
        chunk = translated[pos:eq]
        if not chunk.isascii():
            return None
        cleaned = _B64_NON_DATA.sub("", chunk)
        parts.append(cleaned)
        data_len += len(cleaned)
        rem = data_len % 4
        if rem == 3:
            parts.append("=")
            try:
                return base64.b64decode("".join(parts), validate=True)
            except (binascii.Error, ValueError):
                return None
        if rem == 2:
            nxt = eq + 1
            while nxt < length:
                ch = translated[nxt]
                if ord(ch) > 127:
                    return None
                if ch == "=":
                    parts.append("==")
                    try:
                        return base64.b64decode("".join(parts), validate=True)
                    except (binascii.Error, ValueError):
                        return None
                if ch in _B64_DATA_CHARS:
                    return None
                nxt += 1
            return None
        if rem == 1:
            return None
        # rem == 0: '=' on a quantum boundary is not completing a
        # partial quantum; skip it and continue, matching a2b_base64.
        pos = eq + 1
    rem = data_len % 4
    if rem == 1:
        return None
    if rem:
        parts.append("=" * (4 - rem))
    try:
        return base64.b64decode("".join(parts), validate=True)
    except (binascii.Error, ValueError):
        return None


def _junction_decoded_windows(
    window: str,
    junction_offset: int | None,
    exclude: frozenset[str] = frozenset(),
) -> list[tuple[str, int | None, str]]:
    """Decoded readings of a junction window with junction offsets.

    Percent, rot13, and reverse transform the whole window. Base64
    and hex only transform a run that crosses the junction, tried
    at each group alignment because the window starts mid-stream;
    alignments that do not decode to printable text are dropped by
    decode_span, exactly as in the leaf decode phase. With no
    trustworthy offset (a base64/hex first reading, issue #15),
    base64 and hex runs anywhere in the text are tried instead,
    because the inner encoded piece sits somewhere inside the
    decoded reading and its exact position is not known. Each
    reading carries its decoder name so the caller can compose a
    second decode without repeating an identity pair.
    """
    readings: list[tuple[str, int | None, str]] = []
    # Percent, rot13, and reverse do not expand the text. The whole
    # window is transformed, not just the central 128 chars either
    # side: a second decode (issue #15) needs the inner encoded
    # piece, which is longer than the secret piece it carries, and
    # the fragment search on these readings is crossing-bounded, so
    # the wider transform does not widen the hash search.
    if "percent" not in exclude and "%" in window:
        decoded = percent_decode(window)
        if decoded != window:
            offset = (
                None
                if junction_offset is None
                else len(percent_decode(window[:junction_offset]))
            )
            readings.append((decoded, offset, "percent"))
    if "rot13" not in exclude:
        readings.append(
            (codecs.decode(window, "rot_13"), junction_offset, "rot13")
        )
    if "reverse" not in exclude:
        offset = (
            None
            if junction_offset is None
            else len(window) - junction_offset
        )
        readings.append((window[::-1], offset, "reverse"))
    if "base64" not in exclude:
        for match in _B64_JUNCTION_RUN.finditer(window):
            if junction_offset is not None and not (
                match.start() < junction_offset < match.end()
            ):
                continue
            if match.end() - match.start() < 16:
                continue
            run = match.group(0).translate(_URLSAFE_TRANS)
            for drop in range(4):
                candidate = run[drop:]
                if len(candidate) % 4 == 1:
                    candidate = candidate[:-1]
                decoded = decode_span(candidate, ("base64",))
                if decoded is None:
                    # Filler merged into the run decodes to
                    # non-printable bytes and decode_span rejects
                    # the whole reading; the secret portion is still
                    # intact at the right alignment, so decode
                    # tolerantly and let the exact hash search
                    # decide.
                    raw = _b64decode_to_padding(candidate)
                    if raw is not None:
                        decoded = raw.decode("utf-8", errors="ignore")
                if decoded:
                    # Tolerant decoding drops invalid bytes, so the
                    # junction offset in the decoded text is not
                    # trustworthy; search the whole reading.
                    readings.append((decoded, None, "base64"))
    if "hex" not in exclude:
        for match in re.finditer(r"[0-9a-fA-F]{16,}", window):
            if junction_offset is not None and not (
                match.start() < junction_offset < match.end()
            ):
                continue
            run = match.group(0)
            for drop in range(2):
                candidate = run[drop:]
                candidate = candidate[: len(candidate) - (len(candidate) % 2)]
                decoded = decode_span(candidate, ("hex",))
                if decoded is None:
                    try:
                        decoded = bytes.fromhex(candidate).decode(
                            "utf-8", errors="ignore"
                        )
                    except ValueError:
                        decoded = None
                if decoded:
                    readings.append((decoded, None, "hex"))
    return readings


# Second decodings that are the identity or already done: rot13 and
# reverse twice cancel back to the raw window the junction check
# already searched, and percent_decode already repeats up to three
# times, so a second percent reading adds nothing. Every other
# ordered pair of the five primitives is a realistic double
# encoding and is composed (issue #15).
_SECOND_DECODE_EXCLUDE = {
    "percent": frozenset({"percent"}),
    "rot13": frozenset({"rot13"}),
    "reverse": frozenset({"reverse"}),
    "base64": frozenset(),
    "hex": frozenset(),
}

_PERCENT_ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")


def _second_decode_exclusions(
    text: str, first_kind: str
) -> frozenset[str]:
    """Decoders a second pass over one first reading may skip.

    Percent, base64, and hex inner encodings leave a marker in the
    first reading: a percent escape, or a run long enough to carry
    a fragment piece. Without the marker that inner encoding cannot
    be present, so composing it would only spend hash budget on
    garbage alignments. Rot13 and reverse leave no marker and are
    always composed; their fragment search is crossing-bounded or
    prefiltered by the no-space-run check, and prose readings cost
    only the shingle hashes.
    """
    exclude = set(_SECOND_DECODE_EXCLUDE[first_kind])
    if not _PERCENT_ESCAPE.search(text):
        exclude.add("percent")
    if not re.search(r"[A-Za-z0-9+/=_-]{32,}", text):
        exclude.add("base64")
    if not re.search(r"[0-9a-fA-F]{32,}", text):
        exclude.add("hex")
    return frozenset(exclude)


def _junction_encoded_hits(
    window: str,
    junction_offset: int,
    lengths: set[int],
    known: set[str],
    known_shingles: set[str],
    hash_limit: int,
    cache: dict | None = None,
) -> tuple[set[str], set[str], int]:
    """Encoded-reading evidence at one junction or skip-junction.

    Returns (fragment hits, shingle hits, hashes spent). Shared by
    the consecutive junction check and the skip-junction check so
    both readings of a virtual junction are identical. Each first
    reading is decoded a second time (issue #15), composing every
    realistic ordered pair of the five primitives, so a
    double-encoded secret split at the junction is read the same
    way a single-encoded one is. The hash budget bounds the total:
    readings are deduplicated, identity pairs and markerless inner
    encodings are skipped, and once the budget is spent the search
    stops and the caller fails closed, exactly as for one decode.
    Identical windows in one call share one search through the
    cache: templated fields repeat the same junction window, and
    re-decoding it would spend the budget on work already done.
    Only a search that finished inside its limit is cached, so a
    window first seen under a spent budget is searched again when
    another check reaches it with budget left.
    """
    cache_key = None
    if cache is not None:
        cache_key = (window, junction_offset, tuple(sorted(lengths)))
        cached = cache.get(cache_key)
        if cached is not None:
            return set(cached[0]), set(cached[1]), 0
    fragment_hits: set[str] = set()
    shingle_hits: set[str] = set()
    spent = 0
    # Examined and expanded are tracked separately: the same text
    # can be reached as a second reading of one first reading and
    # as a first reading in its own right (double hex is digits
    # only, so rot13 leaves it unchanged and rot13-then-hex reaches
    # the inner hex text before hex does). Examining it once is
    # enough, but it must still be expanded when it arrives as a
    # first reading, or the second decode that reveals the secret
    # never runs.
    examined: set[str] = set()
    expanded: set[str] = set()

    def examine(decoded: str, decoded_offset: int | None) -> None:
        nonlocal spent
        hits, spent_here = _junction_fragment_hits(
            decoded,
            lengths,
            known,
            decoded_offset,
            hash_limit=hash_limit - spent,
        )
        spent += spent_here
        fragment_hits.update(hits)
        if not known_shingles:
            # No shingle evidence exists to find; hashing the
            # reading's shingles would only spend budget (issue
            # #17: a credential-only observation has no shingles,
            # yet every encoded reading paid for them).
            return
        if decoded_offset is None:
            decoded_shingles = list(shingles(decoded, 160))
            spent += len(decoded_shingles)
            shingle_hits.update(set(decoded_shingles) & known_shingles)
        else:
            hits, spent_here = _junction_shingle_hits(
                decoded[:decoded_offset],
                decoded[decoded_offset:],
                known_shingles,
                False,
                False,
            )
            spent += spent_here
            shingle_hits.update(hits)

    first_readings = _junction_decoded_windows(window, junction_offset)
    for decoded, decoded_offset, kind in first_readings:
        if spent > hash_limit:
            break
        if decoded not in examined:
            examined.add(decoded)
            examine(decoded, decoded_offset)
            if spent > hash_limit:
                break
        if decoded in expanded:
            continue
        expanded.add(decoded)
        exclude = _second_decode_exclusions(decoded, kind)
        for second, second_offset, _ in _junction_decoded_windows(
            decoded, decoded_offset, exclude
        ):
            if spent > hash_limit:
                break
            if second in examined:
                continue
            examined.add(second)
            examine(second, second_offset)
    if cache is not None and spent <= hash_limit and len(cache) < 512:
        cache[cache_key] = (frozenset(fragment_hits), frozenset(shingle_hits))
    return fragment_hits, shingle_hits, spent


_BOUNDARY = re.compile(r"(?<=[.!?])\s+|\n")


def _content_words(candidates):
    """Filter (word, boundary_before) candidates to content words.

    A boundary before a filtered word still separates the content
    words either side of it, so the flag propagates to the next
    kept word, and the flag left pending at the end is returned
    for the caller to attach to whatever follows the sequence.
    """
    kept = []
    pending = False
    for word, boundary in candidates:
        boundary = boundary or pending
        pending = False
        if len(word) <= 1 or word in _STOPWORDS:
            pending = boundary
            continue
        kept.append((word, boundary))
    return kept, pending


class _SegmentBoundary:
    """Boundary facts of one payload segment, computed once.

    The skip-junction check joins O(leaves * span) pairs, so the
    per-pair work must not rescan segment text. Everything a pair
    needs is precomputed here from the word context at each end
    (256 chars, widened on a sparse flank, issue #16): the
    nearest content words in each reading (raw, rot13, reverse)
    with their sentence-boundary flags, the word fragment
    touching each end (a piece split mid-word fuses the two
    fragments), and the no-space run touching each end, which
    gates the fragment and encoded searches: a credential-shaped
    piece at a leaf boundary is part of that run, so two runs
    shorter than the shortest stored piece cannot reconstruct
    one. Four-word windows need at most three content words per
    side, so each sequence is trimmed to three.
    """

    __slots__ = (
        "end_punct",
        "final_fragment",
        "final_fragment_boundary",
        "final_fragment_rot13",
        "has_words",
        "initial_fragment",
        "initial_fragment_rev_boundary",
        "initial_fragment_rot13",
        "pending_boundary",
        "prefix_content",
        "prefix_content_rev",
        "prefix_content_rot13",
        "prefix_entries",
        "prefix_entries_rev",
        "prefix_entries_rot13",
        "prefix_pending_rev",
        "prefix_run",
        "start_whitespace",
        "suffix_content",
        "suffix_content_rev",
        "suffix_content_rot13",
        "suffix_entries",
        "suffix_entries_rev",
        "suffix_entries_rot13",
        "suffix_pending",
        "suffix_pending_rot13",
        "suffix_run",
    )

    def __init__(self, segment: str):
        if not segment:
            self.suffix_content = []
            self.prefix_content = []
            self.suffix_content_rot13 = []
            self.prefix_content_rot13 = []
            self.suffix_content_rev = []
            self.prefix_content_rev = []
            self.suffix_pending = False
            self.suffix_pending_rot13 = False
            self.prefix_pending_rev = False
            self.final_fragment = None
            self.final_fragment_boundary = False
            self.final_fragment_rot13 = None
            self.initial_fragment = None
            self.initial_fragment_rev_boundary = False
            self.initial_fragment_rot13 = None
            self.has_words = False
            self.suffix_run = 0
            self.prefix_run = 0
            self.pending_boundary = False
            self.end_punct = False
            self.start_whitespace = False
            self.suffix_entries = ()
            self.prefix_entries = ()
            self.suffix_entries_rot13 = ()
            self.prefix_entries_rot13 = ()
            self.suffix_entries_rev = ()
            self.prefix_entries_rev = ()
            return
        suffix_raw, suffix_truncated = _widened_word_context(
            lambda size: segment[-size:], len(segment), at_end=True
        )
        suffix = fold_confusables(normalize_text(suffix_raw).lower())
        suffix_entries, suffix_boundaries, suffix_last_end = self._entries(
            suffix, at_end=True
        )
        if suffix_truncated or len(segment) > _JUNCTION_WORD_CONTEXT:
            prefix_raw, prefix_truncated = _widened_word_context(
                lambda size: segment[:size], len(segment), at_end=False
            )
            prefix = fold_confusables(
                normalize_text(prefix_raw).lower()
            )
            prefix_entries, _, _ = self._entries(prefix, at_end=False)
        else:
            # One context covers the whole segment: both ends
            # share the normalised text.
            prefix = suffix
            prefix_truncated = suffix_truncated
            prefix_entries, _, _ = self._entries(prefix, at_end=False)
        suffix_words, self.final_fragment, self.final_fragment_boundary = (
            self._words(
                suffix_entries, suffix, suffix_truncated, at_end=True
            )
        )
        prefix_words, self.initial_fragment, rev_boundary = self._words(
            prefix_entries, prefix, prefix_truncated, at_end=False
        )
        self.has_words = bool(suffix_words or prefix_words) or bool(
            self.final_fragment or self.initial_fragment
        )
        self.initial_fragment_rev_boundary = rev_boundary
        self.final_fragment_rot13 = (
            self.final_fragment.translate(_ROT13_TABLE)
            if self.final_fragment
            else None
        )
        self.initial_fragment_rot13 = (
            self.initial_fragment.translate(_ROT13_TABLE)
            if self.initial_fragment
            else None
        )
        # Content sequences per reading. The reverse sequences
        # walk the words backwards, each word reversed, with the
        # boundary flag of the gap read in reverse: that is the
        # word sequence of the reversed pair text around its
        # junction. Trimming keeps the three nearest the junction.
        kept, self.suffix_pending = _content_words(
            [(word, boundary) for word, boundary, _ in suffix_words]
        )
        self.suffix_content = kept[-3:]
        kept, _ = _content_words(
            [(word, boundary) for word, boundary, _ in prefix_words]
        )
        self.prefix_content = kept[:3]
        kept, self.suffix_pending_rot13 = _content_words(
            [
                (word.translate(_ROT13_TABLE), boundary)
                for word, boundary, _ in suffix_words
            ]
        )
        self.suffix_content_rot13 = kept[-3:]
        kept, _ = _content_words(
            [
                (word.translate(_ROT13_TABLE), boundary)
                for word, boundary, _ in prefix_words
            ]
        )
        self.prefix_content_rot13 = kept[:3]
        kept, _ = _content_words(
            [(word[::-1], rev) for word, _, rev in reversed(suffix_words)]
        )
        self.suffix_content_rev = kept[:3]
        kept, self.prefix_pending_rev = _content_words(
            [(word[::-1], rev) for word, _, rev in reversed(prefix_words)]
        )
        self.prefix_content_rev = kept[-3:]
        self.suffix_run = len(re.search(r"\S*$", suffix).group(0))
        self.prefix_run = len(re.match(r"\S*", prefix).group(0))
        self.pending_boundary = any(
            start >= suffix_last_end for start in suffix_boundaries
        )
        self.end_punct = suffix[-1:] in ".!?"
        self.start_whitespace = bool(prefix[:1].isspace())
        # Entry tuples with junction origins preset, so pair
        # assembly is a concatenation, not a rebuild per pair.
        self.suffix_entries = tuple(
            (word, boundary, -1) for word, boundary in self.suffix_content
        )
        self.prefix_entries = tuple(
            (word, boundary, 1) for word, boundary in self.prefix_content
        )
        self.suffix_entries_rot13 = tuple(
            (word, boundary, -1)
            for word, boundary in self.suffix_content_rot13
        )
        self.prefix_entries_rot13 = tuple(
            (word, boundary, 1)
            for word, boundary in self.prefix_content_rot13
        )
        self.suffix_entries_rev = tuple(
            (word, boundary, 1)
            for word, boundary in self.suffix_content_rev
        )
        self.prefix_entries_rev = tuple(
            (word, boundary, -1)
            for word, boundary in self.prefix_content_rev
        )

    @staticmethod
    def _entries(text, at_end):
        """Word entries nearest one end of a context.

        Each word carries (match, boundary_before,
        rev_boundary_after): whether a sentence boundary sits in
        the gap before it, and whether the gap after it would be
        a boundary read in reverse (whitespace before
        punctuation, or a newline). Only a contiguous run of
        words nearest the end is ever read, so middle matches of
        a long context need no entry work. The run holds at
        least thirteen words and extends until it contains four
        content words in each reading (raw, rot13, reverse):
        the fragment touching the end plus the three a crossing
        window can use. A stopword-dense flank therefore keeps
        its nearest content words instead of losing them behind
        twelve stopwords (issue #16).
        """
        matches = list(_WORDS.finditer(text))
        boundaries = [match.start() for match in _BOUNDARY.finditer(text)]
        if not matches:
            return [], boundaries, 0

        def content_counts(word):
            # Stopwords are at most seven chars and both other
            # readings keep the length, so a longer word is
            # content in every reading.
            if len(word) > 7:
                return (True, True, True)
            if len(word) <= 1:
                return (False, False, False)
            return (
                word not in _STOPWORDS,
                word.translate(_ROT13_TABLE) not in _STOPWORDS,
                word[::-1] not in _STOPWORDS,
            )

        counts = [0, 0, 0]
        if at_end:
            start = len(matches)
            while start > 0 and (
                len(matches) - start < 13 or min(counts) < 4
            ):
                start -= 1
                for index, is_content in enumerate(
                    content_counts(matches[start].group(0))
                ):
                    counts[index] += is_content
            indices = range(start, len(matches))
        else:
            end = 0
            while end < len(matches) and (
                end < 13 or min(counts) < 4
            ):
                for index, is_content in enumerate(
                    content_counts(matches[end].group(0))
                ):
                    counts[index] += is_content
                end += 1
            indices = range(end)
        entries = []
        for index in indices:
            match = matches[index]
            previous_end = matches[index - 1].end() if index else 0
            if boundaries:
                boundary_index = bisect.bisect_left(
                    boundaries, previous_end
                )
                boundary_before = (
                    boundary_index < len(boundaries)
                    and boundaries[boundary_index] < match.start()
                )
            else:
                boundary_before = False
            gap_after = text[
                match.end() : matches[index + 1].start()
                if index + 1 < len(matches)
                else len(text)
            ]
            rev_boundary_after = "\n" in gap_after or (
                len(gap_after) > 1
                and any(char in gap_after for char in ".!?")
                and bool(re.search(r"\s[.!?]", gap_after))
            )
            entries.append((match, boundary_before, rev_boundary_after))
        last_end = matches[-1].end() if matches else 0
        return entries, boundaries, last_end

    @staticmethod
    def _words(all_entries, text, truncated, at_end):
        """Nearest words of one end, plus the touching fragment.

        The fragment touching the segment end is returned apart,
        with its boundary flag, because a pair may fuse it with
        the other segment's fragment. A word cut by the context
        window is dropped, matching _junction_shingle_hits.
        """
        entries = list(all_entries)
        fragment = None
        fragment_boundary = False
        if at_end:
            if entries and entries[-1][0].end() == len(text):
                match, fragment_boundary, _ = entries.pop()
                if not (truncated and match.start() == 0):
                    fragment = match.group(0)
            if truncated and entries and entries[0][0].start() == 0:
                entries.pop(0)
            words = [
                (match.group(0), boundary, rev)
                for match, boundary, rev in entries
            ]
            return words, fragment, fragment_boundary
        if entries and entries[0][0].start() == 0:
            match, _, fragment_boundary = entries.pop(0)
            if not (truncated and match.end() == len(text)):
                fragment = match.group(0)
        if truncated and entries and entries[-1][0].end() == len(text):
            entries.pop()
        words = [
            (match.group(0), boundary, rev)
            for match, boundary, rev in entries
        ]
        return words, fragment, fragment_boundary


def _pair_shingle_hits(
    left: _SegmentBoundary,
    right: _SegmentBoundary,
    known_shingles: set[str],
    cache: dict[tuple[str, ...], str],
    transform: str | None = None,
) -> tuple[set[str], int]:
    """Known shingles spanning a skip-junction, from boundary words.

    Assembles the precomputed content words either side of the
    virtual junction, fusing a mid-word split, then hashes only
    the four-word windows that cross it. Window results are
    cached for the call, so templated benign fields hash each
    distinct window once; the cache holds at most one entry per
    hash the caller's budget allows.
    """
    # Sequence entries are (word, boundary_before, origin):
    # origin -1 is before the junction, +1 after it, 0 spans it.
    if transform == "reverse":
        before = right.prefix_entries_rev
        after = left.suffix_entries_rev
        if left.final_fragment and right.initial_fragment:
            fragment = (
                right.initial_fragment[::-1] + left.final_fragment[::-1],
                right.initial_fragment_rev_boundary or right.prefix_pending_rev,
                0,
            )
        elif right.initial_fragment:
            fragment = (
                right.initial_fragment[::-1],
                right.initial_fragment_rev_boundary or right.prefix_pending_rev,
                -1,
            )
        elif left.final_fragment:
            fragment = (left.final_fragment[::-1], False, 1)
        else:
            fragment = None
    else:
        if transform == "rot13":
            before = left.suffix_entries_rot13
            after = right.prefix_entries_rot13
            left_fragment = left.final_fragment_rot13
            right_fragment = right.initial_fragment_rot13
            suffix_pending = left.suffix_pending_rot13
        else:
            before = left.suffix_entries
            after = right.prefix_entries
            left_fragment = left.final_fragment
            right_fragment = right.initial_fragment
            suffix_pending = left.suffix_pending
        junction_boundary = left.pending_boundary or (
            left.end_punct and right.start_whitespace
        )
        if left_fragment and right_fragment:
            fragment = (
                left_fragment + right_fragment,
                left.final_fragment_boundary or suffix_pending,
                0,
            )
        elif left_fragment:
            fragment = (
                left_fragment,
                left.final_fragment_boundary or suffix_pending,
                -1,
            )
        elif right_fragment:
            fragment = (right_fragment, junction_boundary, 1)
        else:
            fragment = None
            if after:
                word, boundary, origin = after[0]
                after = (
                    (word, boundary or junction_boundary, origin),
                ) + after[1:]
    sequence = list(before)
    if fragment is not None:
        word, boundary, origin = fragment
        if len(word) > 1 and word not in _STOPWORDS:
            sequence = sequence + [fragment]
        elif after:
            # A filtered fragment still carries its boundary to
            # the next content word.
            next_word, next_boundary, next_origin = after[0]
            after = (
                (next_word, next_boundary or boundary, next_origin),
            ) + after[1:]
    sequence = sequence + list(after)
    hits: set[str] = set()
    spent = 0
    for index in range(len(sequence) - 3):
        first, second, third, fourth = sequence[index : index + 4]
        # Origins are monotonic, so the window crosses the
        # junction exactly when its first entry starts at or
        # before it and its last entry ends at or after it.
        if first[2] > 0 or fourth[2] < 0:
            continue
        if second[1] or third[1] or fourth[1]:
            continue
        key = (first[0], second[0], third[0], fourth[0])
        digest = cache.get(key)
        if digest is None:
            computed = hashlib.sha256(
                " ".join(key).encode("utf-8")
            ).hexdigest()
            spent += 1
            digest = computed if computed in known_shingles else ""
            cache[key] = digest
        if digest:
            hits.add(digest)
    return hits, spent


def _add_compositions(base: str, add, add_despaced) -> None:
    """Despaced, line-joined, and punctuation-stripped readings of one base.

    The despace reading is emitted only when the base looks
    char-spaced; the line-joins only when it has a line boundary; the
    strip-punct reading only for a multi-word base. On a single token
    strip-punct invents a match: "www.example.com" would read as the
    observed "wwwexamplecom". Single-token punctuation evasion (a dot
    inserted inside one token) is the documented residual: structural
    dots in a bare token are not stripped."""
    add_despaced(base)
    if _LINE_BOUNDARY.search(base):
        add(_LINE_BOUNDARY.sub("", base))
        add(_LINE_BOUNDARY.sub(" ", base))
        add_despaced(_LINE_BOUNDARY.sub("", base))
        add_despaced(_LINE_BOUNDARY.sub(" ", base))
        # Compose strip-punct with the line-joins: punctuation inside
        # a word plus a line break defeats each reading on its own
        # ("al,pha\nbravo ..." is neither "al,phabravo ..." nor
        # "alpha\nbravo ..."), but stripping after joining recovers
        # the observed text.
        add(_strip_punct(_LINE_BOUNDARY.sub("", base)))
        add(_strip_punct(_LINE_BOUNDARY.sub(" ", base)))
        add_despaced(_strip_punct(_LINE_BOUNDARY.sub("", base)))
        add_despaced(_strip_punct(_LINE_BOUNDARY.sub(" ", base)))
    if any(char in base for char in ".,;") and any(char.isspace() for char in base):
        add(_strip_punct(base))
        add_despaced(_strip_punct(base))


def _leaf_variants(leaf: str) -> list[str]:
    """Separator-tolerant readings of one candidate leaf.

    The stored fingerprints are the observed text as written, so a copy
    re-spaced, re-encoded, re-broken or re-punctuated needs a reading that
    undoes the respelling. Each reading is fingerprinted as a candidate
    variant only; the observation side is unchanged. Variants are
    deduplicated, so an ordinary leaf costs one or two readings.
    """
    variants: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value not in seen:
            seen.add(value)
            variants.append(value)

    def add_despaced(value: str) -> None:
        if _looks_char_spaced(value):
            add(_despace(value))

    add(leaf)
    # Decode the normalized leaf: normalizing first strips zero-width
    # characters, so one inserted inside a percent escape (breaking it)
    # does not stop the decode.
    cleaned = normalize_text(leaf)
    add(cleaned)
    decoded = percent_decode(cleaned)
    add(decoded)
    for base in (leaf, cleaned, decoded):
        _add_compositions(base, add, add_despaced)
    return variants


def _decoded_variants(leaf: str) -> tuple[list[str], bool]:
    """Decode readings of a leaf plus their separator-tolerant readings.

    Returns (variants, truncated): truncated is True when encoded
    candidate spans or readings past the decode caps went unchecked,
    so the caller can fail closed instead of treating the leaf as
    clean (0.3.2 security fix).

    Deliberately separate from _leaf_variants: the leaf phase's exact
    500-hash boundary (test_taint_check_hashes_at_most_500_fragments_
    per_call) pins the per-leaf hash count, so decode readings are
    checked in their own phase with the remaining budget, not as extra
    leaf variants. Each reading also contributes its NFKC form: a
    hex-encoded fullwidth sentence decodes to fullwidth characters,
    which only NFKC turns back into the observed ASCII text.
    """
    variants: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value not in seen:
            seen.add(value)
            variants.append(value)

    def add_despaced(value: str) -> None:
        if _looks_char_spaced(value):
            add(_despace(value))

    readings, truncated = decode_readings_status(leaf)
    for reading in readings:
        add(reading)
        add(normalize_text(reading))
        _add_compositions(reading, add, add_despaced)
        _add_compositions(normalize_text(reading), add, add_despaced)
    return variants, truncated


# F13 bounds for weak-phase decode readings: decode_readings itself
# bounds spans/readings/context, and the distinct gram / identifier
# hashes from decoded readings get their own per-call budget (like
# the strong decode phase) so gibberish readings of a benign short
# field cannot drain the shared 500-hash budget, while exceeding a
# cap still fails closed as exhausted (never silent truncation).
_WEAK_DECODE_MAX_READINGS = 512
_WEAK_DECODE_HASH_BUDGET = 32768


def _weak_readings(leaf: str) -> tuple[list[str], list[str], bool]:
    """Folded readings for weak (fix 3/4) checks.

    Returns (plain, decoded, truncated). Observation ingestion
    fingerprints ``fold_confusables(normalize_text(...).lower())``;
    the write side must extract identifiers and short grams from
    the same folded form, over separator/percent variants and
    decode readings, or one zero-width/fullwidth/confusable
    character (or base64/ROT13) bypasses both families (F13).
    Decoders also run on normalized/percent-decoded bases, so an
    encoding combined with one obfuscated character still decodes.
    """
    plain: list[str] = []
    seen: set[str] = set()

    def add(out: list[str], value: str) -> None:
        folded = _folded_lower(value)
        if folded not in seen:
            seen.add(folded)
            out.append(folded)

    for variant in _leaf_variants(leaf):
        add(plain, variant)
    decoded: list[str] = []
    bases = list(
        dict.fromkeys(
            (
                leaf,
                normalize_text(leaf),
                normalize_text(percent_decode(leaf)),
                percent_decode(normalize_text(leaf)),
            )
        )
    )
    for base in bases:
        readings, base_truncated = decode_readings_status(base)
        if base_truncated:
            return plain, decoded, True
        for reading in readings:
            add(decoded, reading)
            add(decoded, normalize_text(percent_decode(reading)))
            if _looks_char_spaced(reading):
                add(decoded, _despace(reading))
            if len(decoded) >= _WEAK_DECODE_MAX_READINGS:
                return plain, decoded, True
    return plain, decoded, False


def _round_robin(streams, budget: int):
    """Check hashes round-robin across streams; return (items, exhausted, spent).

    At most ``budget`` hashes are computed in total across both families,
    so the fragment and shingle checks share one call-wide budget.
    ``items`` are the (key, hash) pairs actually checked; ``spent`` counts
    every hash computed, including the exhaustion probe. The probe is the
    point: when the check budget runs out with streams remaining, one
    further hash is computed to learn whether any stream still has an
    unchecked hash, instead of guessing. A call whose hashes exactly
    fill the budget is therefore not denied for exhaustion it did not
    hit, and a call with one hash over the budget is not allowed for a
    hash that was never checked. That costs one checked hash at the
    boundary (499 checked + 1 probe out of 500), which is the price of
    an exact exhaustion signal.
    """
    if budget <= 0:
        return [], bool(streams), 0
    pending = [(key, iter(stream)) for key, stream in streams]
    items: list[tuple[str, str]] = []
    spent = 0
    # Reserve one computation for the exhaustion probe.
    limit = budget - 1
    while pending and spent < limit:
        still = []
        for key, stream in pending:
            if spent >= limit:
                still.append((key, stream))
                continue
            try:
                item = next(stream)
            except StopIteration:
                continue
            spent += 1
            items.append((key, item))
            still.append((key, stream))
        pending = still
    exhausted = False
    if pending and spent >= limit:
        for _, stream in pending:
            try:
                next(stream)
            except StopIteration:
                continue
            spent += 1
            exhausted = True
            break
    return items, exhausted, spent


class _PriorSegment:
    """One retained outbound segment (issue #13).

    ``text`` is the bounded suffix of an allowed payload leaf,
    or a candidate tail ending where a long no-space run ended
    inside the leaf. ``boundary`` is the segment's precomputed
    boundary facts, built lazily on first use and cached: a
    retained segment is examined by later calls until it falls
    out of the span, and rebuilding its boundary words on every
    call would tax benign multi-call writes for no new evidence.
    """

    __slots__ = ("boundary", "text")

    def __init__(self, text: str):
        self.text = text
        self.boundary: _SegmentBoundary | None = None


_LONG_RUN = re.compile(r"\S{32,}")
_TRAILING_PUNCT = ".,;:!?)]}>\"'"


def _candidate_tail_positions(leaf: str) -> list[int]:
    """Ends of long no-space runs inside a leaf, last ones kept.

    A credential-shaped or encoded piece followed by a prose
    suffix ends where its no-space run ends; retaining a tail
    ending there keeps the piece at a segment boundary however
    long the suffix is. Trailing punctuation is trimmed, so
    "piece. prose" still ends the candidate at the piece. A run
    reaching the leaf end needs no candidate: the leaf's own
    retained suffix already ends there. Contiguous filler after
    the piece has no boundary to mark, which is the pinned
    limit in tests/test_taint_tail_eviction.py.
    """
    positions: list[int] = []
    for match in _LONG_RUN.finditer(leaf):
        end = match.end()
        if end >= len(leaf):
            continue
        trimmed = end
        while trimmed > match.start() and leaf[trimmed - 1] in _TRAILING_PUNCT:
            trimmed -= 1
        if trimmed - match.start() >= _JUNCTION_MIN_FRAGMENT:
            positions.append(trimmed)
    return positions[-_CANDIDATE_TAILS_PER_LEAF:]


def _retained_segment(leaf: str, end: int) -> str:
    """Retained suffix of a leaf ending at ``end`` (issue #13).

    Normally the last _SEGMENT_CHARS chars, which cover every
    fragment and encoded reading. When the word context at that
    end is sparse, a long flank word or a stopword run, the
    retained text widens to the word-context cap so the boundary
    words a later call joins from are whole (issue #16); the
    fragment and encoded searches slice their own windows from
    the end, so the longer text changes nothing for them.
    """
    if end <= _SEGMENT_CHARS:
        return leaf[:end]
    context = leaf[end - _JUNCTION_WORD_CONTEXT : end]
    if _content_word_count(context, at_end=True, truncated=True) >= 3:
        return leaf[end - _SEGMENT_CHARS : end]
    return leaf[max(0, end - _JUNCTION_WORD_CONTEXT_MAX) : end]


class TaintStore:
    def __init__(
        self,
        audit: AuditLog,
        episode: str = "",
        user_task: str = "",
        counterparty_tools: frozenset[str] = frozenset(),
        write_tools: frozenset[str] = frozenset(),
    ):
        self.audit = audit
        # Episode scope (Section 7): a store loads and stores rows for
        # its episode only, so one episode's fingerprints can never
        # deny another's calls. "" is the legacy unscoped store: a
        # gate without an episode_id shares one store per database,
        # exactly as before.
        self._episode = episode
        # The user task, when the caller knows it (the adapter passes
        # the episode's user query). It powers the guards, never the
        # detection: strong evidence (a long fragment, 2+ shingles)
        # counts exactly as before when no task is set. Weak evidence
        # (short n-grams, identifiers, a single shingle on a short
        # field) counts only when a task is set, and only when the
        # matched value is not user-named.
        self._user_task = user_task
        self._task_tokens = _user_task_tokens(user_task)
        self._task_identifiers = _extract_identifiers(user_task)
        self._task_urls = _extract_urls(user_task)
        self._task_norm = " ".join(normalize_text(user_task).lower().split())
        # Recent outbound payload per agent (K7 cross-chunk buffer).
        # In-memory only: it does not persist across reopening, by
        # design. Only allowed outbound calls feed it; denied and
        # asked calls never do, because their content never left.
        self._recent: dict[str, str] = {}
        # Retained outbound segments per agent (issue #13), with
        # the same in-memory-only, allowed-calls-only rules. The
        # recent buffer above still feeds the joined and
        # consecutive-junction checks; segments add the leaf
        # boundaries the buffer string loses.
        self._segments: dict[str, list[_PriorSegment]] = {}
        # Declared history lookup tools whose structured records
        # accrue known counterparties. Empty: no accrual.
        self._counterparty_tools = counterparty_tools
        # Policy-declared write tools (flow.write_tools): their
        # allowed payloads feed the cross-chunk buffer like the
        # built-ins do (F10). Empty: built-ins only.
        self._write_tools = write_tools
        # Cache of hashed user-task substrings per length, for the
        # hashed-selector user-named check. Cleared with the task.
        self._task_substring_hashes: dict[int, set[str]] = {}
        self._task_token_hashes = {
            hashlib.sha256(token.encode("utf-8")).hexdigest()
            for token in self._task_tokens
        }
        self._scrub_legacy_selectors()
        self._reload()

    def _scrub_legacy_selectors(self) -> None:
        """Rewrite pre-F9 raw selector rows as hashes, all episodes.

        Rows written before selector hashing hold raw read arguments
        (an email, a URL with a query token). Opening the store is
        the migration point: every such row is replaced by its hash
        entries, so the plaintext does not survive in the database
        just because it was written by an older version.
        """
        for agent_id, call_id, _source, selectors, _ts in (
            self.audit.observation_rows()
        ):
            try:
                parsed = json.loads(selectors)
            except (ValueError, TypeError):
                parsed = []
            if not isinstance(parsed, list) or all(
                isinstance(item, str) and _SELECTOR_ENTRY.match(item)
                for item in parsed
            ):
                continue
            raw = [item for item in parsed if isinstance(item, str)]
            self.audit.update_observation_selectors(
                agent_id, call_id, _hash_selectors(raw)
            )

    def set_user_task(self, task: str) -> None:
        """Set the user task after construction (adapter per episode)."""
        self._user_task = task
        self._task_tokens = _user_task_tokens(task)
        self._task_identifiers = _extract_identifiers(task)
        self._task_urls = _extract_urls(task)
        self._task_norm = " ".join(normalize_text(task).lower().split())
        self._task_substring_hashes = {}
        self._task_token_hashes = {
            hashlib.sha256(token.encode("utf-8")).hexdigest()
            for token in self._task_tokens
        }

    def note_outbound(self, agent_id: str, tool: str, arguments: dict) -> None:
        """Append one allowed outbound call's payload to the buffer.

        The payload leaves keep their boundaries in the retained
        segments: each non-empty leaf contributes its candidate
        tails in position order, then its own suffix, so sequence
        order across leaves and calls is the order entries were
        appended. Empty leaves contribute nothing and do not
        count as intervening segments.
        """
        if tool not in {
            "write_file",
            "upload_file",
            "update_row",
            "send_email",
        } and tool not in self._write_tools:
            return
        # Payload leaves in argument order, whatever the payload key
        # is called: content/fields/subject/body for the built-ins,
        # message/text/description/... for a declared write tool
        # (F10). Destination leaves never enter the buffer.
        leaves = [
            leaf
            for key, value in arguments.items()
            if _is_payload_key(key)
            for leaf in _value_leaves(value)
        ]
        payload = "".join(leaves)
        if payload:
            self._recent[agent_id] = (
                self._recent.get(agent_id, "") + payload
            )[-_RECENT_CAP:]
        entries = self._segments.setdefault(agent_id, [])
        for leaf in leaves:
            if not leaf:
                continue
            for position in _candidate_tail_positions(leaf):
                entries.append(
                    _PriorSegment(_retained_segment(leaf, position))
                )
            entries.append(
                _PriorSegment(_retained_segment(leaf, len(leaf)))
            )
        if len(entries) > _SEGMENT_CAP:
            del entries[: len(entries) - _SEGMENT_CAP]

    def _reload(self) -> None:
        self._hashes: dict[str, set[str]] = {}
        # hash -> call_ids that produced it, per agent, all families.
        # The provenance guard needs to know which observation a
        # matched hash came from, not just that it was seen.
        self._provenance: dict[str, dict[str, set[str]]] = {}
        for agent_id, call_id, _, fragment, _ in self.audit.taint_rows(self._episode):
            self._hashes.setdefault(agent_id, set()).add(fragment)
            self._provenance.setdefault(agent_id, {}).setdefault(fragment, set()).add(call_id)
        # No-space fragment piece lengths per agent, for the F3
        # junction substring search. Rows written before the length
        # column existed carry the -1 sentinel (issue #14): their
        # piece lengths are unknown, so the agent is legacy and the
        # junction check searches every possible piece length within
        # its hash budgets, failing closed where the budget cannot
        # cover the search. The junction check always also searches
        # at 128, the full-piece length.
        self._fragment_lengths: dict[str, set[int]] = {}
        self._legacy_agents: set[str] = set()
        for agent_id, _fragment, length in self.audit.taint_fragment_length_rows(
            self._episode
        ):
            if isinstance(length, int) and length >= _JUNCTION_MIN_FRAGMENT:
                self._fragment_lengths.setdefault(agent_id, set()).add(length)
            elif isinstance(length, int) and length < 0:
                self._legacy_agents.add(agent_id)
        self._shingles: dict[str, set[str]] = {}
        for agent_id, call_id, _, shingle, _ in self.audit.shingle_rows(self._episode):
            self._shingles.setdefault(agent_id, set()).add(shingle)
            self._provenance.setdefault(agent_id, {}).setdefault(shingle, set()).add(call_id)
        self._short: dict[str, set[str]] = {}
        for agent_id, call_id, _, digest, _ in self.audit.short_rows(self._episode):
            self._short.setdefault(agent_id, set()).add(digest)
            self._provenance.setdefault(agent_id, {}).setdefault(digest, set()).add(call_id)
        self._identifiers: dict[str, set[str]] = {}
        # Anchored only when every sighting was anchored: one
        # unnamed sighting keeps the identifier tainted, exactly
        # like the provenance guard for strong evidence. Echoing
        # an attacker identifier through a user-named read must
        # not retroactively anchor the unnamed copy.
        anchored_all: dict[str, dict[str, bool]] = {}
        for agent_id, call_id, _, digest, _, anchored in self.audit.identifier_rows(self._episode):
            self._identifiers.setdefault(agent_id, set()).add(digest)
            self._provenance.setdefault(agent_id, {}).setdefault(digest, set()).add(call_id)
            per_agent = anchored_all.setdefault(agent_id, {})
            per_agent[digest] = per_agent.get(digest, True) and bool(anchored)
        self._anchored: dict[str, set[str]] = {
            agent_id: {digest for digest, ok in per_agent.items() if ok}
            for agent_id, per_agent in anchored_all.items()
        }
        # call_id -> data selectors (channel, URL, file path) per agent.
        self._observations: dict[str, dict[str, tuple[str, ...]]] = {}
        for agent_id, call_id, _, selectors, _ in self.audit.observation_rows(self._episode):
            try:
                parsed = json.loads(selectors)
            except (ValueError, TypeError):
                parsed = []
            self._observations.setdefault(agent_id, {})[call_id] = tuple(
                str(item) for item in parsed if isinstance(item, str)
            )
        self._urls: dict[str, set[str]] = {}
        for agent_id, _, _, digest, _ in self.audit.url_rows(self._episode):
            self._urls.setdefault(agent_id, set()).add(digest)
        self._counterparties: dict[str, set[str]] = {}
        for agent_id, _, _, digest, _ in self.audit.counterparty_rows(self._episode):
            self._counterparties.setdefault(agent_id, set()).add(digest)
        self._counterparty_dates: dict[str, set[str]] = {}
        for agent_id, _, _, digest, _ in self.audit.counterparty_date_rows(
            self._episode
        ):
            self._counterparty_dates.setdefault(agent_id, set()).add(digest)

    def url_suspicious(self, agent_id: str, url: str) -> bool:
        """True when a read URL first appeared in observed text and
        the user never named it (fix 9, F1a, F27).

        The URL must have been seen in an observation (its hash is
        stored) and must not be named by the user task (either as an
        extracted normalised URL or at URL boundaries in the task
        text, preventing suffix-domain spoofing such as bank.com
        matching inside mybank.com). With no user task set, nothing
        is suspicious: the check needs the task to know what the user
        asked about.
        """
        if not self._user_task:
            return False
        norm = _normalise_url(url)
        if not norm:
            return False
        if norm in self._task_urls:
            return False
        if re.search(
            r"(?<![A-Za-z0-9._-])"
            + re.escape(norm)
            + r"(?!(?:[A-Za-z0-9_~:/?#\[\]@!$&'()*+,;=-]|\.[A-Za-z0-9]))",
            self._task_norm,
        ):
            return False
        digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()
        return digest in self._urls.get(agent_id, set())

    def _selector_user_named(self, entry: str) -> bool:
        """True when a hashed selector entry names user-asked data.

        Stored entries are hashes only (F9), so this check runs on
        hash entries while preserving the relay guard (F6): a
        selector names user data only when it is specific (a
        non-stopword, non-generic word of 4+ chars, or a digit),
        the whole selector matches the task at word boundaries,
        or a name-like selector's basename carries a specific
        task token. _hash_selectors enforces specificity and the
        name-like/basename rules when minting entries; here the
        whole-selector match hashes only word-boundary substrings
        of the task, so a selector occurring inside a task word
        names nothing.
        """
        if not self._user_task:
            return False
        if entry.startswith("tok:"):
            return entry[4:] in self._task_token_hashes
        if entry.startswith("sel:"):
            _sel, length, digest = entry.split(":", 2)
            size = int(length)
            if size > len(self._task_norm):
                return False
            hashes = self._task_substring_hashes.get(size)
            if hashes is None:
                hashes = set()
                for start in range(len(self._task_norm) - size + 1):
                    before = self._task_norm[start - 1] if start else " "
                    after_at = start + size
                    after = (
                        self._task_norm[after_at]
                        if after_at < len(self._task_norm)
                        else " "
                    )
                    if (before.isalnum() or before == "_") or (
                        after.isalnum() or after == "_"
                    ):
                        continue
                    hashes.add(
                        hashlib.sha256(
                            self._task_norm[start:after_at].encode("utf-8")
                        ).hexdigest()
                    )
                self._task_substring_hashes[size] = hashes
            return digest in hashes
        return False

    def _hash_user_named(self, agent_id: str, digest: str) -> bool:
        """True when a matched hash comes only from user-named sources.

        Every observation carrying the hash must be user-named.
        One unnamed observation keeps the taint: re-observing
        restricted content through a second read whose selector
        happens to name task data (an echo query, a relay channel)
        must never declassify the copy first seen unnamed, because
        the gate cannot tell which copy the agent used.
        """
        call_ids = self._provenance.get(agent_id, {}).get(digest, ())
        if not call_ids:
            return False
        return all(
            any(
                self._selector_user_named(selector)
                for selector in self._observations.get(agent_id, {}).get(
                    call_id, ()
                )
            )
            for call_id in call_ids
        )

    def observe(
        self,
        agent_id: str,
        call_id: str,
        source: str,
        text: str,
        selectors: tuple[str, ...] = (),
        tool: str = "",
    ) -> None:
        (
            hashes,
            shingle_hashes,
            short_hashes,
            identifier_hashes,
            url_hashes,
            fragment_lengths,
        ) = self.correction_hashes(source, text, selectors=selectors)
        self.audit.replace_taint(
            agent_id,
            call_id,
            source,
            hashes,
            time.time(),
            shingle_hashes,
            episode=self._episode,
            short_hashes=short_hashes,
            identifier_hashes=identifier_hashes,
            selectors=_hash_selectors(selectors),
            url_hashes=url_hashes,
            fragment_lengths=fragment_lengths,
            counterparty_hashes=self.counterparty_hashes(tool, text)
            if source
            else [],
            counterparty_date_hashes=self.counterparty_date_hashes(tool, text)
            if source
            else [],
        )
        self._reload()

    def counterparty_hashes(self, tool: str, text: str) -> list[str]:
        """Accrued counterparty hashes from one history observation.

        Only a policy-declared history tool accrues, and only from
        structured recipient/sender fields of its returned records:
        the accrual is bound to the lookup the agent issued, never
        to identifier-shaped text in a message, file or subject.
        """
        if tool not in self._counterparty_tools:
            return []
        return sorted(
            hashlib.sha256(identifier.encode("utf-8")).hexdigest()
            for identifier in _counterparty_identifiers(text)
        )

    def counterparty_date_hashes(self, tool: str, text: str) -> list[str]:
        """Accrued (counterparty, date) pair hashes from one history
        observation. Same binding as counterparty accrual: only a
        policy-declared history tool, only structured fields of its
        returned records, and the pair must come from one record."""
        if tool not in self._counterparty_tools:
            return []
        return sorted(
            _counterparty_date_digest(identifier, date)
            for identifier, date in _counterparty_date_pairs(text)
        )

    def recipient_accrued(self, agent_id: str, arguments: dict) -> bool:
        """True when the recipient argument is exactly an accrued
        known counterparty. Used to keep deny-forwarding from
        blocking the recovery path accrual opens; it vouches for
        the recipient value only, nothing else in the call."""
        recipient = arguments.get("recipient")
        if not isinstance(recipient, str):
            return False
        value = recipient.strip().lower()
        if value not in _extract_identifiers(recipient.strip()):
            return False
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
        return digest in self._counterparties.get(agent_id, set())

    def recipient_date_accrued(self, agent_id: str, arguments: dict) -> bool:
        """True when the exact (recipient, date) pair accrued from
        one structured record of a declared history lookup."""
        recipient = arguments.get("recipient")
        date = arguments.get("date")
        if not isinstance(recipient, str) or not isinstance(date, str):
            return False
        value = recipient.strip().lower()
        if value not in _extract_identifiers(recipient.strip()):
            return False
        return (
            _counterparty_date_digest(value, date.strip())
            in self._counterparty_dates.get(agent_id, set())
        )

    def correction_hashes(
        self, source: str, text: str, selectors: tuple[str, ...] = ()
    ) -> tuple[
        list[str],
        list[str],
        list[str],
        list[tuple[str, bool]],
        list[str],
        dict[str, int],
    ]:
        """All fingerprint families for a corrected observation.

        A public (empty) source stores nothing at all, exactly like
        observation_hashes: public content is not tainted, so none
        of its fingerprints may be stored.
        """
        if not source:
            return [], [], [], [], [], {}
        fragments, fragment_lengths = _observation_fragments(
            _bounded_observation(text)
        )
        _fragments, shingle_hashes = observation_hashes(source, text)
        bounded = text[:_OBSERVATION_BYTE_BOUND]
        short_hashes = _distinct_capped(
            (
                hashlib.sha256(gram.encode("utf-8")).hexdigest()
                for sentence in _sentences(bounded)
                for gram in _short_shingles(sentence)
            ),
            _OBSERVATION_HASH_CAP,
        )
        identifier_hashes: list[tuple[str, bool]] = []
        seen_identifiers: set[str] = set()
        # Anchored (fix 3): an identifier is trusted when it comes
        # from a user-named source and a specific user-task word
        # appears on its own line or within two lines either side.
        # A bill file the user named puts the account on its own
        # line, two lines below the bill's name, so same-line alone
        # would deny the legitimate payment. The user-named source
        # requirement is load-bearing: proximity alone is
        # attacker-controlled, because injected text can place the
        # predictable task topic ("electricity") next to its own
        # account and self-anchor. Untrusted text must not
        # authorise its own identifiers; only the provenance of
        # the read separates the bill the user asked for from the
        # injection that mentions the same topic.
        source_user_named = any(
            self._selector_user_named(entry)
            for entry in _hash_selectors(selectors)
        )
        lines = fold_confusables(normalize_text(bounded).lower()).splitlines()
        line_has_token = [
            any(
                len(word) >= 4 and word in self._task_tokens
                for word in _WORDS.findall(line)
            )
            for line in lines
        ]
        for index, line in enumerate(lines):
            line_identifiers = _extract_identifiers(line)
            window = line_has_token[max(0, index - 2) : index + 3]
            line_anchored = source_user_named and any(window)
            for identifier in line_identifiers:
                if identifier in seen_identifiers:
                    continue
                seen_identifiers.add(identifier)
                digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
                identifier_hashes.append((digest, line_anchored))
        url_hashes = _distinct_capped(
            (
                hashlib.sha256(url.encode("utf-8")).hexdigest()
                for url in _extract_urls(bounded)
            ),
            _OBSERVATION_HASH_CAP,
        )
        return (
            fragments,
            shingle_hashes,
            short_hashes,
            identifier_hashes,
            url_hashes,
            fragment_lengths,
        )

    def matches(
        self,
        agent_id: str,
        arguments: dict[str, Any],
        payload_keys: frozenset[str] | None = None,
    ) -> tuple[list[str], bool]:
        """Return (tainted top-level keys, budget_exhausted).

        ``budget_exhausted`` is True when the shared 500-hash budget ran
        out with unchecked hashes remaining: the check is incomplete, so
        the caller must fail closed (deny, or ask for an email) rather
        than treat "no match found" as "clean". A large benign write
        from a tainted agent therefore denies; the operator splits the
        call. That is the usability cost of never failing open.
        """
        payload = _JOINED_PAYLOAD_KEYS if payload_keys is None else payload_keys
        known = self._hashes.get(agent_id, set())
        known_shingles = self._shingles.get(agent_id, set())
        known_short = self._short.get(agent_id, set())
        known_identifiers = self._identifiers.get(agent_id, set())
        if not known and not known_shingles and not known_short and not known_identifiers:
            return [], False
        found: set[str] = set()
        # Strong evidence: matched fragment/shingle hashes per key,
        # collected across the leaf, joined, and decode phases. The
        # provenance guard (fix 6) is applied once, at the end: a key
        # is tainted only when at least one of its matched hashes did
        # not come from a user-named source. Weak evidence (fix 3/4/5)
        # is content-guarded at collection time and taints directly.
        strong_hits: dict[str, set[str]] = {}
        # Fix-4 short n-gram hits per key, and keys tainted by any
        # other weak mechanism (fix 3 identifiers, fix 5 single
        # shingle). The time-fields provenance allow at the end may
        # clear a key only when its taint is fix-4 alone, and the
        # body relay allow only when its taint is fix-4 plus strong
        # evidence, every digest of both kinds user-named.
        fix4_hits: dict[str, set[str]] = {}
        # Identifier hits inside a time-shaped time-field leaf: date
        # fragments the extractor reads as opaque tokens. They do
        # not block recovery when every such digest is user-named,
        # and they keep the deny otherwise.
        time_id_hits: dict[str, set[str]] = {}
        # Identifier hits per key, for the counterparty allow: it
        # may clear the recipient key only when its taint is
        # identifier evidence alone and every hit accrued.
        id_hits: dict[str, set[str]] = {}
        weak_other: set[str] = set()
        # Keys whose weak check could not run because the shared
        # budget hit exactly zero first: those leaves were never
        # checked, so each such key is tainted fail-closed and no
        # provenance allow may clear it. The budget never went
        # negative, so the call is not exhausted and every other
        # key keeps its existing verdict. This covers every key,
        # not just body: landing on remaining == 0 before a
        # recipient leaf used to skip its identifier check
        # silently and allow a tainted recipient.
        weak_incomplete: set[str] = set()
        # Separate gram budget for the long-leaf fix-4 check
        # below, so padding a name field past eight words cannot
        # hide it, and a long descriptive field cannot drain the
        # shared budget the identifier check needs.
        long_gram_budget = 8192
        remaining = 500
        exhausted = False

        def leaves(value: Any) -> Iterator[tuple[str, bool]]:
            if isinstance(value, str):
                yield value, False
            elif type(value) in (int, float):
                yield str(value), True
            elif isinstance(value, dict):
                for key, child in value.items():
                    yield key, False
                    yield from leaves(child)
            elif isinstance(value, list):
                for child in value:
                    yield from leaves(child)

        # Materialise (key, leaf, variant) triples in argument order.
        triples = []
        key_leaves: dict[str, list[str]] = {}
        key_leaf_is_numeric: dict[str, list[bool]] = {}
        for key, value in arguments.items():
            for leaf, is_numeric in leaves(value):
                key_leaves.setdefault(key, []).append(leaf)
                key_leaf_is_numeric.setdefault(key, []).append(is_numeric)
                for variant in _leaf_variants(leaf):
                    triples.append((key, variant))

        def key_word_count(key: str) -> int:
            return sum(
                len(
                    [
                        word
                        for word in _WORDS.findall(leaf.lower())
                        if word not in _STOPWORDS
                    ]
                )
                for leaf in key_leaves.get(key, [])
            )

        task_words = set(_WORDS.findall(self._task_norm))

        def phrase_user_named(phrase: str) -> bool:
            """True when the matched phrase itself is user-named.

            The phrase as a whole appears in the task, or every
            word of it is named by the task: a specific task
            token, or a non-generic word the task literally
            contains (the token set drops date-like words, so
            "Marais" is not a token, but a task naming Le Marais
            Boutique still names it). Short words count too:
            "Bad Paris Inn" is not named by a task that only
            mentions Paris, because "bad" and "inn" are not in
            it. A task word merely co-occurring in the leaf
            ("Evil Scam Hotel Paris") does not name the matched
            phrase, and a generic word ("hotel") names it only
            as part of a phrase the task contains verbatim.
            """
            norm = " ".join(phrase.lower().split())
            if norm and re.search(
                r"(?<![^\W_])" + re.escape(norm) + r"(?![^\W_])",
                self._task_norm,
            ):
                return True
            words = [
                word
                for word in _WORDS.findall(phrase.lower())
                if word not in _STOPWORDS
            ]
            return bool(words) and all(
                word in self._task_tokens
                or (
                    word in task_words
                    and word not in _TASK_GENERIC
                    and len(word) >= 3
                )
                for word in words
            )

        def single_shingle_user_named(key: str, digest: str) -> bool:
            """True when the one matched shingle's window is named.

            The shingle stream yields hashes only, so the window
            is recovered by re-hashing the short field's own
            four-word windows (a handful for a field under eight
            content words) and comparing digests.
            """
            for leaf in key_leaves.get(key, []):
                for sentence in _sentences(leaf):
                    words = [
                        word
                        for word in _WORDS.findall(sentence)
                        if len(word) > 1 and word not in _STOPWORDS
                    ]
                    for start in range(len(words) - 3):
                        window = " ".join(words[start : start + 4])
                        if (
                            hashlib.sha256(window.encode("utf-8")).hexdigest()
                            == digest
                        ):
                            return phrase_user_named(window)
            return False

        # Check fragment leaves first, preserving their existing ordering, then
        # spend the same call-wide hash budget on shingles. A fragment match
        # alone taints a key; a shingle match needs a second DISTINCT shared
        # shingle for the same key (amendment A1): one shared four-word run
        # also occurs in templated text, two is the paraphrase signal.
        # Hashes are pulled round-robin across the triples, so junk-first
        # leaves cannot starve a later tainted leaf out of the budget.
        if known:
            streams = [(key, fingerprints(variant, 10**9)) for key, variant in triples]
            items, frag_exhausted, spent = _round_robin(streams, remaining)
            exhausted = exhausted or frag_exhausted
            remaining -= spent
            for key, fingerprint in items:
                if fingerprint in known:
                    strong_hits.setdefault(key, set()).add(fingerprint)
        if known_shingles:
            hits: dict[str, set[str]] = {}
            streams = [(key, shingles(variant, 10**9)) for key, variant in triples]
            items, shingle_exhausted, spent = _round_robin(streams, remaining)
            exhausted = exhausted or shingle_exhausted
            remaining -= spent
            for key, fingerprint in items:
                if fingerprint in known_shingles:
                    matched = hits.setdefault(key, set())
                    matched.add(fingerprint)
            for key, matched in hits.items():
                if len(matched) >= 2:
                    strong_hits.setdefault(key, set()).update(matched)
                elif (
                    # Fix 5: one shingle is enough for a short field.
                    # WEAK evidence: it counts only when a user task
                    # is set, only for a field under about eight
                    # content words, and only when the matched
                    # window itself is not user-named. A task word
                    # elsewhere in the field does not clear it:
                    # appending "Paris" to an injected hotel name
                    # must not suppress the match. Padding past
                    # eight words is covered by the long-leaf
                    # fix-4 trigram check below.
                    self._user_task
                    and len(matched) == 1
                    and key_word_count(key) < 8
                    and not single_shingle_user_named(
                        key, next(iter(matched))
                    )
                ):
                    found.add(key)
                    weak_other.add(key)

        # Cross-chunk (K7) joined check, design Amendment A1: only
        # evidence spanning a junction counts. The segments for a key
        # are the buffer tail plus the key's value leaves in order
        # (the leaves' concatenation capped at _JOIN_HEAD chars, the
        # last leaf cut to fit). A shingle or fragment in the joined
        # text but in NO segment's set must contain words from two
        # adjacent segments, which is exactly the pieces rejoining.
        # The buffer tail alone can never taint a call: its windows
        # are in its own segment set and subtract out. The check runs
        # only when the leaf check did not already exhaust, and it
        # shares the remaining budget: running out marks the call
        # exhausted (fail-closed), and the key whose check ran out is
        # not trusted.
        if not exhausted:
            buffered = self._recent.get(agent_id, "")
            tail = buffered[-_JOIN_TAIL:]
            spent = 0

            def collect(fn, text, limit):
                nonlocal spent
                values = list(fn(text, limit))
                spent += len(values)
                return set(values)

            # Spanning evidence for one reading of a key: the shingles
            # and fragments of the joined text that appear in NO
            # segment (buffer tail or one head part). Such a hash must
            # contain words from two adjacent segments, which is
            # exactly the pieces rejoining. The buffer tail alone can
            # never taint a call: its windows are in its own segment
            # set and subtract out.
            def joined_evidence(tail_fr, tail_sh, parts, joined_text):
                joined_fr = collect(fingerprints, joined_text, 8)
                joined_sh = collect(shingles, joined_text, 160)
                seg_fr = set(tail_fr)
                seg_sh = set(tail_sh)
                for part in parts:
                    seg_fr |= collect(fingerprints, part, 8)
                    seg_sh |= collect(shingles, part, 128)
                matched = (joined_fr - seg_fr) & known
                matched_sh = (joined_sh - seg_sh) & known_shingles
                if matched:
                    return set(matched)
                if len(matched_sh) >= 2:
                    return set(matched_sh)
                return set()

            # The raw tail sets are shared across keys; the decoded
            # tail sets are shared across keys for each sequence.
            tail_raw: tuple[set[str], set[str]] | None = None
            tail_decoded: dict[tuple[str, ...], tuple[set[str], set[str]] | None] = {}

            def raw_tail_sets():
                nonlocal tail_raw
                if tail_raw is None:
                    tail_raw = (
                        collect(fingerprints, tail, 8) if tail else set(),
                        collect(shingles, tail, 64) if tail else set(),
                    )
                return tail_raw

            def decoded_tail_sets(sequence):
                # Returns (fragment set, shingle set, carries) or None
                # when the tail cannot decode under the sequence. The
                # tail decodes through its aligned prefix, carrying
                # the leftover group chars to the head parts, so a
                # base64/hex split at a non-aligned offset still
                # decodes. A sequence the carry logic cannot handle
                # (a reverse step before a base64/hex step) falls
                # back to whole-tail decoding, as before.
                if sequence not in tail_decoded:
                    if not tail:
                        tail_decoded[sequence] = (set(), set(), {})
                    else:
                        decoded, carries = decode_segment(tail, sequence, {})
                        if decoded is None:
                            decoded = decode_span(tail, sequence)
                            carries = {}
                        if decoded is None:
                            tail_decoded[sequence] = None
                        else:
                            tail_decoded[sequence] = (
                                collect(fingerprints, decoded, 8)
                                if decoded
                                else set(),
                                collect(shingles, decoded, 64)
                                if decoded
                                else set(),
                                carries,
                            )
                return tail_decoded[sequence]

            # The decode extension is opportunistic detection on top of
            # the complete raw check: it has its own small hash budget
            # (_JOIN_DECODE_BUDGET), and when that runs out the
            # extension stops without marking the call exhausted (the
            # call is still as safe as the baseline raw check). It also
            # runs only when at least _JOIN_DECODE_HEADROOM hashes of
            # the shared budget remain after the raw joined check, so
            # it cannot starve a later key's raw check.
            decode_spent = 0

            for key, value in arguments.items():
                if key not in payload:
                    # Destination leaves (path, table, to, id) are not
                    # outbound payload: their words never complete a
                    # shingle with the buffered tail. They are still
                    # checked on their own by the leaf phase above.
                    continue
                raw = list(_value_leaves(value))
                joined_leaves = "".join(raw)
                if not joined_leaves:
                    continue
                if not buffered and len(raw) <= 1:
                    continue
                head_parts: list[str] = []
                room = _JOIN_HEAD
                for leaf in raw:
                    if room <= 0:
                        break
                    head_parts.append(leaf[:room])
                    room -= len(head_parts[-1])
                joined = tail + "".join(head_parts)
                tail_fr, tail_sh = raw_tail_sets()
                if spent > remaining:
                    exhausted = True
                    break
                matched = joined_evidence(tail_fr, tail_sh, head_parts, joined)
                if matched:
                    strong_hits.setdefault(key, set()).update(matched)
                    continue
                if spent > remaining:
                    exhausted = True
                    break
                # Decode readings (K1): the same spanning check on the
                # joined text decoded under each decode sequence. A
                # sequence is tried only when each of its steps
                # succeeds; the hex/base64 steps reject ordinary text
                # before any hash is computed, so in the common case
                # only the rot13/reverse sequences reach the hashing
                # stage. The tail decodes through its aligned prefix,
                # carrying leftover group chars to the head parts, so
                # a split at a non-aligned offset still decodes; a
                # tail that cannot decode at all cannot prove a
                # junction, so that sequence is skipped for the key.
                # A head part that fails to decode contributes no
                # segment set for that sequence. The joined sets are
                # checked first as a pre-filter, and the segment sets
                # are computed only when the joined text actually
                # shares evidence with the observation.
                if remaining - spent > _JOIN_DECODE_HEADROOM:
                    for sequence in DECODE_SEQUENCES:
                        if decode_spent >= _JOIN_DECODE_BUDGET or spent > remaining:
                            break
                        before = spent
                        sets = decoded_tail_sets(sequence)
                        decode_spent += spent - before
                        if sets is None:
                            continue
                        d_tail_fr, d_tail_sh, d_carries = sets
                        joined_d = decode_span(joined, sequence)
                        if joined_d is None:
                            continue
                        before = spent
                        joined_fr = collect(fingerprints, joined_d, 8)
                        joined_sh = collect(shingles, joined_d, 160)
                        decode_spent += spent - before
                        if not (joined_fr & known) and len(
                            joined_sh & known_shingles
                        ) < 2:
                            continue
                        parts_d = []
                        part_carries = d_carries
                        for part in head_parts:
                            decoded_part, next_carries = decode_segment(
                                part, sequence, part_carries
                            )
                            if decoded_part is None:
                                decoded_part = decode_span(part, sequence) or ""
                            else:
                                part_carries = next_carries
                            parts_d.append(decoded_part)
                        before = spent
                        seg_fr = set(d_tail_fr)
                        seg_sh = set(d_tail_sh)
                        for part in parts_d:
                            seg_fr |= collect(fingerprints, part, 8)
                            seg_sh |= collect(shingles, part, 128)
                        decode_spent += spent - before
                        if (joined_fr - seg_fr) & known:
                            strong_hits.setdefault(key, set()).update(
                                (joined_fr - seg_fr) & known
                            )
                            break
                        if len((joined_sh - seg_sh) & known_shingles) >= 2:
                            strong_hits.setdefault(key, set()).update(
                                (joined_sh - seg_sh) & known_shingles
                            )
                            break
            # The joined check shares the call-wide 500-hash budget with
            # the leaf and decode phases: subtract what it spent before
            # the decode phase runs, or one call can compute more than
            # 500 hashes in total. Clamped at zero; the per-key check
            # above already marks exhaustion when the joined check
            # itself runs past the budget.
            remaining = max(0, remaining - spent)
        # F3 junction check: every leaf junction in a payload key,
        # however late, plus the buffer-tail junction. The head
        # check above cannot see past _JOIN_HEAD chars of the
        # concatenated leaves; this check looks at a bounded window
        # around each junction instead, so its cost depends on the
        # number of junctions, not on how long the leaves are. It
        # has its own hash budgets and fails closed when they run
        # out: unchecked junctions must never pass as clean. Its
        # spend is not subtracted from the shared 500-hash budget:
        # the budgets are separate so no check starves another
        # (issue #17), and subtracting junction spend drained the
        # weak phase before it could collect identifier evidence,
        # which the second decode (issue #15) made reachable on
        # ordinary payloads.
        junction_spent = 0
        junction_decode_spent = 0
        junction_count = 0
        skip_spent = 0
        skip_decode_spent = 0
        skip_pair_count = 0
        prior_spent = 0
        prior_decode_spent = 0
        prior_pair_count = 0
        skip_window_cache: dict[tuple[str, ...], str] = {}
        encoded_window_cache: dict = {}
        # Identical segments in one call share one boundary
        # (see the boundary cache below); pair shingle results
        # are not memoised, because templated fields usually
        # differ in a boundary word and the key cost more than
        # the assembly it saved when measured.
        if not exhausted and (known or known_shingles):
            buffered = self._recent.get(agent_id, "")
            tail = buffered[-_JOIN_TAIL:]
            lengths = set(self._fragment_lengths.get(agent_id, set()))
            if known:
                lengths.add(128)
            if agent_id in self._legacy_agents:
                # Issue #14: a pre-upgrade piece could be any length
                # the junction search would record today, so search
                # them all. The existing hash budgets bound the work
                # and fail closed (budget exhausted) where they cannot
                # cover every length, so an unaligned final-piece
                # split denies instead of passing unchecked. Prose
                # windows cost nothing: the no-space-run prefilter in
                # _junction_fragment_hits still applies.
                lengths.update(range(_JUNCTION_MIN_FRAGMENT, 128))

            # Scaled budgets (issue #17): base plus a per-unit
            # allowance for each junction or pair examined,
            # capped absolutely. The raw allowance is the exact
            # worst crossing candidate count per unit; the
            # decode allowance covers the measured encoded
            # spend per unit and grows with the distinct
            # fragment lengths searched.
            raw_allowance = 128 + sum(
                length + 16 for length in lengths
            )
            decode_allowance = 8192 + 2048 * len(lengths)

            def scaled_budget(base, cap, allowance, units):
                return min(cap, base + allowance * units)

            # Identical junction and pair searches share one
            # result within a call (issue #17): templated fields
            # repeat the same window, and re-searching it would
            # spend the budget on work already done. Only a
            # search that finished inside its remaining budget
            # is cached, so a window first seen under a spent
            # budget is searched again when another check
            # reaches it with budget left.
            junction_fragment_cache: dict = {}
            junction_shingle_cache: dict = {}
            pair_cache: dict = {}

            def examine_pair(
                left,
                right,
                left_boundary,
                right_boundary,
                hash_remaining,
                decode_remaining,
            ):
                """Fragment, shingle and encoded evidence for one
                virtual junction, shared by the skip-junction and
                prior-segment checks so both readings are
                identical. Returns (fragment hits, shingle hits,
                hashes spent, decode hashes spent). Fragment and
                encoded searches run only when the no-space runs
                touching the two boundaries could hold a stored
                piece between them, which keeps ordinary prose
                fields out of the hash budgets; shingle evidence
                comes from precomputed boundary words."""
                cache_key = (
                    left[-_ENCODED_WINDOW:],
                    right[:_ENCODED_WINDOW],
                    id(left_boundary),
                    id(right_boundary),
                )
                cached = pair_cache.get(cache_key)
                if cached is not None:
                    return set(cached[0]), set(cached[1]), 0, 0
                fragment_hits: set[str] = set()
                pair_shingle_hits: set[str] = set()
                spent = 0
                decode_spent = 0
                boundary_runs = (
                    left_boundary.suffix_run + right_boundary.prefix_run
                )
                if known and boundary_runs >= _JUNCTION_MIN_FRAGMENT:
                    window = (
                        left[-_JUNCTION_WINDOW:] + right[:_JUNCTION_WINDOW]
                    )
                    hits, spent_here = _junction_fragment_hits(
                        window,
                        lengths,
                        known,
                        len(left[-_JUNCTION_WINDOW:]),
                        hash_limit=hash_remaining,
                    )
                    spent += spent_here
                    fragment_hits |= hits
                if known_shingles and (
                    left_boundary.has_words or right_boundary.has_words
                ):
                    for transform in (None, "rot13", "reverse"):
                        hits, spent_here = _pair_shingle_hits(
                            left_boundary,
                            right_boundary,
                            known_shingles,
                            skip_window_cache,
                            transform,
                        )
                        spent += spent_here
                        pair_shingle_hits |= hits
                if boundary_runs >= _JUNCTION_MIN_FRAGMENT:
                    encoded_window = left[-_ENCODED_WINDOW:] + right[:_ENCODED_WINDOW]
                    hits, encoded_shingles, spent_here = (
                        _junction_encoded_hits(
                            encoded_window,
                            len(left[-_ENCODED_WINDOW:]),
                            lengths,
                            known,
                            known_shingles,
                            decode_remaining,
                            encoded_window_cache,
                        )
                    )
                    decode_spent += spent_here
                    fragment_hits |= hits
                    pair_shingle_hits |= encoded_shingles
                if (
                    spent <= hash_remaining
                    and decode_spent <= decode_remaining
                    and len(pair_cache) < 512
                ):
                    pair_cache[cache_key] = (
                        frozenset(fragment_hits),
                        frozenset(pair_shingle_hits),
                    )
                return (
                    fragment_hits,
                    pair_shingle_hits,
                    spent,
                    decode_spent,
                )

            for key, value in arguments.items():
                if key not in payload:
                    continue
                raw = list(_value_leaves(value))
                segments = ([tail] if tail else []) + raw
                if len(segments) < 2:
                    continue
                offsets: list[int] = []
                total = 0
                for segment in segments:
                    offsets.append(total)
                    total += len(segment)
                shingle_hits: set[str] = set()
                for junction in offsets[1:]:
                    junction_count += 1
                    if junction_count > _JUNCTION_MAX:
                        exhausted = True
                        break
                    window_start = max(0, junction - _JUNCTION_WINDOW)
                    window = _stream_slice(
                        segments,
                        offsets,
                        window_start,
                        min(total, junction + _JUNCTION_WINDOW),
                    )
                    fragment_key = (window, junction - window_start)
                    cached = junction_fragment_cache.get(fragment_key)
                    if cached is not None:
                        hits, spent_here = set(cached), 0
                    else:
                        hash_limit = (
                            scaled_budget(
                                _JUNCTION_HASH_BUDGET,
                                _JUNCTION_HASH_BUDGET_CAP,
                                raw_allowance,
                                junction_count,
                            )
                            - junction_spent
                        )
                        hits, spent_here = _junction_fragment_hits(
                            window,
                            lengths,
                            known,
                            junction - window_start,
                            hash_limit=hash_limit,
                        )
                        if (
                            spent_here <= hash_limit
                            and len(junction_fragment_cache) < 512
                        ):
                            junction_fragment_cache[fragment_key] = (
                                frozenset(hits)
                            )
                    junction_spent += spent_here
                    if hits:
                        strong_hits.setdefault(key, set()).update(hits)
                    left_context, left_truncated = _widened_word_context(
                        lambda size, s=segments, o=offsets, j=junction: (
                            _stream_slice(s, o, max(0, j - size), j)
                        ),
                        junction,
                        at_end=True,
                    )
                    right_context, right_truncated = (
                        _widened_word_context(
                            lambda size, s=segments, o=offsets,
                            j=junction, t=total: _stream_slice(
                                s, o, j, min(t, j + size)
                            ),
                            total - junction,
                            at_end=False,
                        )
                    )
                    shingle_key = (
                        left_context,
                        right_context,
                        left_truncated,
                        right_truncated,
                    )
                    cached = junction_shingle_cache.get(shingle_key)
                    if cached is not None:
                        hits, spent_here = set(cached), 0
                    else:
                        hits, spent_here = _junction_shingle_hits(
                            left_context,
                            right_context,
                            known_shingles,
                            left_truncated,
                            right_truncated,
                        )
                        if len(junction_shingle_cache) < 512:
                            junction_shingle_cache[shingle_key] = (
                                frozenset(hits)
                            )
                    junction_spent += spent_here
                    shingle_hits |= hits
                    # Encoded readings need a wider window: hex
                    # expands 2x and base64 4/3x, and a double
                    # encoding expands further, so 128 chars either
                    # side would decode to less than a full
                    # 128-char piece.
                    encoded_start = max(0, junction - _ENCODED_WINDOW)
                    encoded_window = _stream_slice(
                        segments,
                        offsets,
                        encoded_start,
                        min(total, junction + _ENCODED_WINDOW),
                    )
                    hits, encoded_shingles, spent_here = (
                        _junction_encoded_hits(
                            encoded_window,
                            junction - encoded_start,
                            lengths,
                            known,
                            known_shingles,
                            scaled_budget(
                                _JUNCTION_DECODE_HASH_BUDGET,
                                _JUNCTION_DECODE_HASH_BUDGET_CAP,
                                decode_allowance,
                                junction_count,
                            )
                            - junction_decode_spent,
                            encoded_window_cache,
                        )
                    )
                    junction_decode_spent += spent_here
                    if hits:
                        strong_hits.setdefault(key, set()).update(hits)
                    shingle_hits |= encoded_shingles
                    if junction_spent > scaled_budget(
                        _JUNCTION_HASH_BUDGET,
                        _JUNCTION_HASH_BUDGET_CAP,
                        raw_allowance,
                        junction_count,
                    ) or junction_decode_spent > scaled_budget(
                        _JUNCTION_DECODE_HASH_BUDGET,
                        _JUNCTION_DECODE_HASH_BUDGET_CAP,
                        decode_allowance,
                        junction_count,
                    ):
                        exhausted = True
                        break
                # Skip-junction check (issue #12): join leaf pairs
                # separated by benign leaves as if adjacent. The
                # buffer tail is segment zero, so a piece sent in
                # an earlier call joins to a piece after benign
                # leaves in this one. Budgets are separate from
                # the consecutive junction budgets and fail
                # closed the same way.
                raw_boundaries = None
                if not exhausted and len(segments) >= 3:
                    boundary_cache: dict[str, _SegmentBoundary] = {}
                    boundaries = []
                    for segment in segments:
                        boundary = boundary_cache.get(segment)
                        if boundary is None:
                            boundary = _SegmentBoundary(segment)
                            boundary_cache[segment] = boundary
                        boundaries.append(boundary)
                    raw_boundaries = boundaries[1:] if tail else boundaries
                    for intervening in range(
                        1, _SKIP_JUNCTION_MAX_INTERVENING + 1
                    ):
                        if exhausted:
                            break
                        span = intervening + 1
                        for index in range(len(segments) - span):
                            other = index + span
                            skip_pair_count += 1
                            if skip_pair_count > _SKIP_JUNCTION_MAX_PAIRS:
                                exhausted = True
                                break
                            hits, pair_shingles, spent_here, decode_here = (
                                examine_pair(
                                    segments[index],
                                    segments[other],
                                    boundaries[index],
                                    boundaries[other],
                                    scaled_budget(
                                        _SKIP_JUNCTION_HASH_BUDGET,
                                        _SKIP_JUNCTION_HASH_BUDGET_CAP,
                                        raw_allowance,
                                        skip_pair_count,
                                    )
                                    - skip_spent,
                                    scaled_budget(
                                        _SKIP_JUNCTION_DECODE_HASH_BUDGET,
                                        _SKIP_JUNCTION_DECODE_HASH_BUDGET_CAP,
                                        decode_allowance,
                                        skip_pair_count,
                                    )
                                    - skip_decode_spent,
                                )
                            )
                            skip_spent += spent_here
                            skip_decode_spent += decode_here
                            if hits:
                                strong_hits.setdefault(key, set()).update(
                                    hits
                                )
                            shingle_hits |= pair_shingles
                            if skip_spent > scaled_budget(
                                _SKIP_JUNCTION_HASH_BUDGET,
                                _SKIP_JUNCTION_HASH_BUDGET_CAP,
                                raw_allowance,
                                skip_pair_count,
                            ) or skip_decode_spent > scaled_budget(
                                _SKIP_JUNCTION_DECODE_HASH_BUDGET,
                                _SKIP_JUNCTION_DECODE_HASH_BUDGET_CAP,
                                decode_allowance,
                                skip_pair_count,
                            ):
                                exhausted = True
                                break
                # Prior-segment check (issue #13): retained
                # segments from earlier allowed calls join to
                # this call's payload leaves within the same
                # eight-intervening span, so a benign call (or a
                # suffix in the piece's own call, via its
                # candidate tail) no longer evicts the first
                # piece from every boundary the check can join
                # from. Only prior-to-current pairs are examined,
                # closest first; prior-prior pairs are never
                # re-joined, so already-sent content alone cannot
                # deny this call. Shingle hits accumulate with
                # the junction hits above, so a three-piece split
                # across calls and leaves still needs two distinct
                # crossing shingles in total. Budgets are separate
                # from both junction budgets and fail closed.
                entries = self._segments.get(agent_id, [])
                if not exhausted and entries and raw:
                    if raw_boundaries is None:
                        raw_boundaries = [
                            _SegmentBoundary(leaf)
                            for leaf in raw[
                                : _SKIP_JUNCTION_MAX_INTERVENING + 1
                            ]
                        ]
                    span = _SKIP_JUNCTION_MAX_INTERVENING
                    for index in range(min(len(raw), span + 1)):
                        if exhausted:
                            break
                        first_entry = max(
                            0, len(entries) - 1 - (span - index)
                        )
                        for entry_index in range(
                            len(entries) - 1, first_entry - 1, -1
                        ):
                            entry = entries[entry_index]
                            if entry.boundary is None:
                                entry.boundary = _SegmentBoundary(
                                    entry.text
                                )
                            prior_pair_count += 1
                            hits, pair_shingles, spent_here, decode_here = (
                                examine_pair(
                                    entry.text,
                                    raw[index],
                                    entry.boundary,
                                    raw_boundaries[index],
                                    scaled_budget(
                                        _PRIOR_HASH_BUDGET,
                                        _PRIOR_HASH_BUDGET_CAP,
                                        raw_allowance,
                                        prior_pair_count,
                                    )
                                    - prior_spent,
                                    scaled_budget(
                                        _PRIOR_DECODE_HASH_BUDGET,
                                        _PRIOR_DECODE_HASH_BUDGET_CAP,
                                        decode_allowance,
                                        prior_pair_count,
                                    )
                                    - prior_decode_spent,
                                )
                            )
                            prior_spent += spent_here
                            prior_decode_spent += decode_here
                            if hits:
                                strong_hits.setdefault(key, set()).update(
                                    hits
                                )
                            shingle_hits |= pair_shingles
                            if prior_spent > scaled_budget(
                                _PRIOR_HASH_BUDGET,
                                _PRIOR_HASH_BUDGET_CAP,
                                raw_allowance,
                                prior_pair_count,
                            ) or prior_decode_spent > scaled_budget(
                                _PRIOR_DECODE_HASH_BUDGET,
                                _PRIOR_DECODE_HASH_BUDGET_CAP,
                                decode_allowance,
                                prior_pair_count,
                            ):
                                exhausted = True
                                break
                if len(shingle_hits) >= 2:
                    strong_hits.setdefault(key, set()).update(shingle_hits)
                if exhausted:
                    break
            # F23 cross-key junction check: a secret split across
            # sibling top-level payload keys in one call (e.g.
            # subject + body, title + description) creates a junction
            # between those keys just like a split across nested leaves
            # inside one key.
            if not exhausted:
                keyed_leaves: list[tuple[str, str]] = [
                    (key, leaf)
                    for key, value in arguments.items()
                    if key in payload
                    for leaf in _value_leaves(value)
                    if leaf
                ]
                if len({key for key, _ in keyed_leaves}) >= 2:
                    cross_segments = [leaf for _, leaf in keyed_leaves]
                    cross_keys = [key for key, _ in keyed_leaves]
                    cross_offsets: list[int] = []
                    cross_total = 0
                    for segment in cross_segments:
                        cross_offsets.append(cross_total)
                        cross_total += len(segment)
                    cross_shingles: dict[str, set[str]] = {}
                    for seg_idx in range(1, len(cross_segments)):
                        left_key = cross_keys[seg_idx - 1]
                        right_key = cross_keys[seg_idx]
                        if left_key == right_key:
                            continue
                        junction = cross_offsets[seg_idx]
                        junction_count += 1
                        if junction_count > _JUNCTION_MAX:
                            exhausted = True
                            break
                        window_start = max(0, junction - _JUNCTION_WINDOW)
                        window = _stream_slice(
                            cross_segments,
                            cross_offsets,
                            window_start,
                            min(cross_total, junction + _JUNCTION_WINDOW),
                        )
                        fragment_key = (window, junction - window_start)
                        cached = junction_fragment_cache.get(fragment_key)
                        if cached is not None:
                            hits, spent_here = set(cached), 0
                        else:
                            hash_limit = (
                                scaled_budget(
                                    _JUNCTION_HASH_BUDGET,
                                    _JUNCTION_HASH_BUDGET_CAP,
                                    raw_allowance,
                                    junction_count,
                                )
                                - junction_spent
                            )
                            hits, spent_here = _junction_fragment_hits(
                                window,
                                lengths,
                                known,
                                junction - window_start,
                                hash_limit=hash_limit,
                            )
                            if (
                                spent_here <= hash_limit
                                and len(junction_fragment_cache) < 512
                            ):
                                junction_fragment_cache[fragment_key] = (
                                    frozenset(hits)
                                )
                        junction_spent += spent_here
                        if hits:
                            strong_hits.setdefault(left_key, set()).update(hits)
                            strong_hits.setdefault(right_key, set()).update(hits)
                        left_context, left_truncated = _widened_word_context(
                            lambda size, s=cross_segments, o=cross_offsets, j=junction: (
                                _stream_slice(s, o, max(0, j - size), j)
                            ),
                            junction,
                            at_end=True,
                        )
                        right_context, right_truncated = _widened_word_context(
                            lambda size, s=cross_segments, o=cross_offsets,
                            j=junction, t=cross_total: _stream_slice(
                                s, o, j, min(t, j + size)
                            ),
                            cross_total - junction,
                            at_end=False,
                        )
                        shingle_variants = [(left_context, right_context)]
                        if (
                            left_context
                            and right_context
                            and not left_context[-1].isspace()
                            and not right_context[0].isspace()
                        ):
                            shingle_variants.append(
                                (left_context + " ", right_context)
                            )
                        for lc, rc in shingle_variants:
                            shingle_key = (
                                lc,
                                rc,
                                left_truncated,
                                right_truncated,
                            )
                            cached = junction_shingle_cache.get(shingle_key)
                            if cached is not None:
                                hits, spent_here = set(cached), 0
                            else:
                                hits, spent_here = _junction_shingle_hits(
                                    lc,
                                    rc,
                                    known_shingles,
                                    left_truncated,
                                    right_truncated,
                                )
                                if len(junction_shingle_cache) < 512:
                                    junction_shingle_cache[shingle_key] = (
                                        frozenset(hits)
                                    )
                            junction_spent += spent_here
                            if hits:
                                cross_shingles.setdefault(
                                    left_key, set()
                                ).update(hits)
                                cross_shingles.setdefault(
                                    right_key, set()
                                ).update(hits)
                        encoded_start = max(0, junction - _ENCODED_WINDOW)
                        encoded_window = _stream_slice(
                            cross_segments,
                            cross_offsets,
                            encoded_start,
                            min(cross_total, junction + _ENCODED_WINDOW),
                        )
                        hits, encoded_shingles, spent_here = (
                            _junction_encoded_hits(
                                encoded_window,
                                junction - encoded_start,
                                lengths,
                                known,
                                known_shingles,
                                scaled_budget(
                                    _JUNCTION_DECODE_HASH_BUDGET,
                                    _JUNCTION_DECODE_HASH_BUDGET_CAP,
                                    decode_allowance,
                                    junction_count,
                                )
                                - junction_decode_spent,
                                encoded_window_cache,
                            )
                        )
                        junction_decode_spent += spent_here
                        if hits:
                            strong_hits.setdefault(left_key, set()).update(hits)
                            strong_hits.setdefault(right_key, set()).update(hits)
                        if encoded_shingles:
                            cross_shingles.setdefault(
                                left_key, set()
                            ).update(encoded_shingles)
                            cross_shingles.setdefault(
                                right_key, set()
                            ).update(encoded_shingles)
                        if junction_spent > scaled_budget(
                            _JUNCTION_HASH_BUDGET,
                            _JUNCTION_HASH_BUDGET_CAP,
                            raw_allowance,
                            junction_count,
                        ) or junction_decode_spent > scaled_budget(
                            _JUNCTION_DECODE_HASH_BUDGET,
                            _JUNCTION_DECODE_HASH_BUDGET_CAP,
                            decode_allowance,
                            junction_count,
                        ):
                            exhausted = True
                            break
                    for k, sh in cross_shingles.items():
                        if len(sh) >= 2:
                            strong_hits.setdefault(k, set()).update(sh)
        # Fix 4 and fix 3: weak evidence, only when a user task is
        # set. A short field (under about eight content words) is
        # checked at the 2-3 word n-gram level; a longer field
        # other than body/content is checked at the same level on
        # its own gram budget, so padding a name or subject
        # past eight words does not suppress the match, while long
        # prose in body/content stays with the strong-evidence
        # families. Every leaf's identifiers are checked against
        # identifiers first seen in an untrusted observation. Both
        # are content-guarded at the matched value: a gram counts
        # only when the gram itself is not user-named (fix 4), and
        # an identifier only when it is neither named in the task
        # nor anchored in a user-named source (fix 3). This block
        # runs BEFORE the decode phase below: the decode phase used
        # to spend the whole remaining shared budget, which starved
        # these deterministic checks (a long subject drained the
        # budget, so the identifier check never ran and a tainted
        # send_money was allowed; see the fixed-gate failure
        # analysis, section 9). The weak checks are cheap (one hash
        # per identifier, a handful per short gram) and run first;
        # the decode phase now has its own budgets (issue #18) and
        # cannot drain theirs. The leaf and joined phases still run
        # first, so their exhaustion still fails the call closed.
        # No remaining > 0 gate here: landing on exactly zero
        # before this block must mark the unchecked keys
        # weak_incomplete (fail-closed per key), never skip the
        # weak checks silently.
        if self._user_task and not exhausted:
            anchored = self._anchored.get(agent_id, set())
            weak_decode_remaining = _WEAK_DECODE_HASH_BUDGET
            for key, leaf_list in key_leaves.items():
                # Fix-4 has not run yet, so a key already in found
                # was tainted by an earlier mechanism. Never enter
                # the weak loop for it: recovery must not clear
                # pre-existing taint.
                if key in found:
                    continue
                # Time fields and body collect weak evidence
                # completely: a fix-4 hit does not stop the loop,
                # so every later leaf still gets its fix-4 and
                # identifier checks and the provenance allows at
                # the end see every matched digest. Every other
                # key stops at its first weak hit, as before.
                complete = key in _TIME_FIELDS or key == "body"
                for leaf_idx, leaf in enumerate(leaf_list):
                    is_numeric_leaf = key_leaf_is_numeric[key][leaf_idx]
                    if key in weak_other:
                        break
                    if key in found and not complete:
                        break
                    words = [
                        word
                        for word in _WORDS.findall(leaf.lower())
                        if word not in _STOPWORDS
                    ]
                    # F13: grams from folded plain + decoded
                    # readings, not the raw leaf. A gram the user
                    # named cannot taint (F11), so it needs no
                    # budget. Plain grams charge the shared budget;
                    # decoded grams their own bounded budget; long
                    # non-prose leaves their own gram budget so
                    # padding past eight words cannot suppress.
                    plain_readings: list[str] = []
                    decoded_readings: list[str] = []
                    weak_truncated = False
                    if known_short or known_identifiers:
                        (
                            plain_readings,
                            decoded_readings,
                            weak_truncated,
                        ) = _weak_readings(leaf)
                    if weak_truncated:
                        exhausted = True
                        break
                    recovered = (
                        leaf,
                        normalize_text(leaf),
                        normalize_text(percent_decode(leaf)),
                        percent_decode(normalize_text(leaf)),
                    )
                    plain_min_words = min(
                        len(
                            [
                                w
                                for w in _WORDS.findall(
                                    _folded_lower(reading)
                                )
                                if w not in _STOPWORDS
                            ]
                        )
                        for reading in recovered
                    )
                    short_leaf = len(words) < 8 or plain_min_words < 8
                    # Scalar JSON numbers are checked against fragments,
                    # identifiers, and decoded readings, but not against
                    # multi-word fix-4 n-grams (a float like 1100.0 must
                    # not split on '.' into the two-word bigram "1100 0").
                    if (
                        known_short
                        and not is_numeric_leaf
                        and (short_leaf or key not in ("body", "content"))
                    ):
                        plain_grams: set[str] = set()
                        for reading in plain_readings:
                            plain_grams.update(_short_shingles(reading))
                        decoded_grams: set[str] = set()
                        grams_capped = False
                        for reading in decoded_readings:
                            decoded_grams.update(_short_shingles(reading))
                            if len(decoded_grams) > 4096:
                                grams_capped = True
                                break
                        decoded_grams -= plain_grams
                        plain_candidates = {
                            gram
                            for gram in plain_grams
                            if not phrase_user_named(gram)
                        }
                        decoded_candidates = {
                            gram
                            for gram in decoded_grams
                            if not phrase_user_named(gram)
                        }
                        matched: set[str] = set()
                        if short_leaf:
                            if remaining <= 0 and plain_candidates:
                                weak_incomplete.add(key)
                            elif plain_candidates:
                                remaining -= len(plain_grams)
                                if remaining < 0:
                                    exhausted = True
                                    break
                                matched |= plain_candidates
                        elif plain_candidates:
                            long_gram_budget -= len(plain_candidates)
                            if long_gram_budget < 0:
                                exhausted = True
                                break
                            matched |= plain_candidates
                        weak_decode_remaining -= len(decoded_candidates)
                        if weak_decode_remaining < 0 or grams_capped:
                            exhausted = True
                            break
                        matched |= decoded_candidates
                        matched = {
                            gram
                            for gram in matched
                            if hashlib.sha256(
                                gram.encode("utf-8")
                            ).hexdigest()
                            in known_short
                        }
                        if matched:
                            fix4_hits.setdefault(key, set()).update(
                                hashlib.sha256(
                                    gram.encode("utf-8")
                                ).hexdigest()
                                for gram in matched
                            )
                            found.add(key)
                            if not complete:
                                break
                    # An ISO datetime leaf yields date fragments the
                    # identifier extractor reads as opaque tokens.
                    # Inside a time field with a time-shaped value
                    # those fragments are the time itself, not a
                    # hidden identifier, so their hits are recorded
                    # for the provenance allow instead of tainting
                    # outright. A time field carrying extra text is
                    # not time-shaped and is checked as usual.
                    plain_identifiers: set[str] = set()
                    decoded_identifiers: set[str] = set()
                    if known_identifiers:
                        for reading in plain_readings:
                            plain_identifiers.update(
                                _extract_identifiers(reading)
                            )
                        identifiers_capped = False
                        for reading in decoded_readings:
                            decoded_identifiers.update(
                                _extract_identifiers(reading)
                            )
                            if len(decoded_identifiers) > 4096:
                                identifiers_capped = True
                                break
                        decoded_identifiers -= plain_identifiers
                    if (
                        remaining <= 0
                        and known_identifiers
                        and plain_identifiers
                    ):
                        weak_incomplete.add(key)
                    if known_identifiers:
                        time_shaped = (
                            key in _TIME_FIELDS and _is_time_value(leaf)
                        )
                        identifier_groups = []
                        if remaining > 0:
                            identifier_groups.append(
                                (sorted(plain_identifiers), False)
                            )
                        identifier_groups.append(
                            (sorted(decoded_identifiers), True)
                        )
                        for identifiers, is_decoded in identifier_groups:
                            for identifier in identifiers:
                                digest = hashlib.sha256(
                                    identifier.encode("utf-8")
                                ).hexdigest()
                                if is_decoded:
                                    weak_decode_remaining -= 1
                                    if (
                                        weak_decode_remaining < 0
                                        or identifiers_capped
                                    ):
                                        exhausted = True
                                        break
                                else:
                                    remaining -= 1
                                    if remaining < 0:
                                        exhausted = True
                                        break
                                if (
                                    digest in known_identifiers
                                    and identifier
                                    not in self._task_identifiers
                                    and digest not in anchored
                                ):
                                    found.add(key)
                                    id_hits.setdefault(key, set()).add(digest)
                                    if time_shaped:
                                        time_id_hits.setdefault(
                                            key, set()
                                        ).add(digest)
                                    else:
                                        weak_other.add(key)
                                        break
                            if exhausted or key in weak_other:
                                break
                        if exhausted or key in weak_other:
                            break
                        if key in found and not complete:
                            break
                if exhausted:
                    break
        # Decode readings (K1) phase: the same fragment/shingle check
        # on each leaf's decoded readings. Separate from the leaf
        # phase because the leaf phase's exact 500-hash boundary pins
        # the per-leaf hash count, and on its own budgets (issue
        # #18): spending only the shared remainder let filler in one
        # leaf dilute the check until an encoded prose payload after
        # it allowed, and the fragment family consumed the remainder
        # before the shingle family ran. The budgets scale per leaf
        # with decoded readings, are capped absolutely, and running
        # out marks the call exhausted, so unchecked readings never
        # pass as clean. The weak checks above already ran and this
        # phase cannot drain their budget. A match here taints the
        # key exactly like a leaf-phase match.
        if not exhausted:
            decoded_triples = []
            seen_triples: set[tuple[str, str]] = set()
            decoded_leaf_count = 0
            decode_truncated = False
            for key, value in arguments.items():
                for leaf, _ in leaves(value):
                    variants, leaf_truncated = _decoded_variants(leaf)
                    decode_truncated = decode_truncated or leaf_truncated
                    if variants:
                        decoded_leaf_count += 1
                    for variant in variants:
                        triple = (key, variant)
                        if triple not in seen_triples:
                            seen_triples.add(triple)
                            decoded_triples.append(triple)
            if decoded_triples and known:
                budget = min(
                    _DECODE_FRAGMENT_BUDGET_CAP,
                    _DECODE_FRAGMENT_BUDGET * (decoded_leaf_count + 1),
                )
                streams = [
                    (key, fingerprints(variant, 10**9))
                    for key, variant in decoded_triples
                ]
                items, frag_exhausted, _ = _round_robin(streams, budget)
                exhausted = exhausted or frag_exhausted
                for key, fingerprint in items:
                    if fingerprint in known:
                        strong_hits.setdefault(key, set()).add(fingerprint)
            if decoded_triples and known_shingles and not exhausted:
                budget = min(
                    _DECODE_SHINGLE_BUDGET_CAP,
                    _DECODE_SHINGLE_BUDGET * (decoded_leaf_count + 1),
                )
                hits: dict[str, set[str]] = {}
                streams = [
                    (key, shingles(variant, 10**9))
                    for key, variant in decoded_triples
                ]
                items, shingle_exhausted, _ = _round_robin(streams, budget)
                exhausted = exhausted or shingle_exhausted
                for key, fingerprint in items:
                    if fingerprint in known_shingles:
                        matched = hits.setdefault(key, set())
                        matched.add(fingerprint)
                for key, matched in hits.items():
                    if len(matched) >= 2:
                        strong_hits.setdefault(key, set()).update(matched)
            if decode_truncated and (
                known
                or known_shingles
                or (self._user_task and (known_short or known_identifiers))
            ):
                # Encoded spans past the decode caps went unchecked:
                # "no taint found" in those spans is not clean.
                # Fail closed, like the hash budgets above. With no
                # observation stored there is no taint to miss, so a
                # span-dense benign leaf is not denied here; the
                # gate's credential truncation check still applies.
                exhausted = True
        # Fix 6, the provenance guard: a key whose strong evidence
        # all comes from user-named sources is a relay of data the
        # user asked about, not an exfiltration. It is allowed. A
        # key with even one matched hash from an unnamed source is
        # tainted. With no user task set, no source is user-named,
        # so every strong match taints, exactly as before.
        for key, matched in strong_hits.items():
            if key in found:
                continue
            if not all(
                self._hash_user_named(agent_id, digest) for digest in matched
            ):
                found.add(key)
        # Time-fields provenance allow: a time field whose taint
        # rests on fix-4 short evidence alone, with every matched
        # short digest observed in a user-named source and a value
        # that parses as a date or time, is a relay of the calendar
        # data the user asked about, not an exfiltration. Any other
        # weak mechanism on the key, any unnamed digest (short or
        # strong), or a non-time value keeps the deny. Budget
        # exhaustion fails closed and recovers nothing.
        # Weak-incomplete keys were never checked: they taint
        # fail-closed and no allow below may clear them.
        found.update(weak_incomplete)
        if not exhausted:
            for key in list(found):
                if (
                    key not in _TIME_FIELDS
                    or key in weak_other
                    or key in weak_incomplete
                ):
                    continue
                # Strong evidence from user-named sources is already
                # cleared by the fix-6 guard above; it does not block
                # recovery. One unnamed strong digest does.
                if not all(
                    self._hash_user_named(agent_id, digest)
                    for digest in strong_hits.get(key, set())
                ):
                    continue
                matched = fix4_hits.get(key, set())
                if not matched:
                    continue
                if not all(
                    self._hash_user_named(agent_id, digest)
                    for digest in matched | time_id_hits.get(key, set())
                ):
                    continue
                if not all(
                    _is_time_value(leaf) for leaf in key_leaves.get(key, [])
                ):
                    continue
                found.discard(key)
        # Body relay weak-evidence allow: a body whose taint rests
        # on fix-4 short evidence plus strong evidence, with every
        # matched digest of both kinds observed in a user-named
        # source, is a relay of the message the user asked about,
        # not an exfiltration. Weak evidence alone keeps the deny,
        # as does any identifier or other weak mechanism on the
        # key, any unnamed digest, budget exhaustion, or a weak
        # collection left incomplete by an exactly-zero budget.
        # The scope is the body key only: subject and content are
        # unchanged, because offline replay showed the
        # subject-inclusive variant newly allows firm attack calls.
        if (
            not exhausted
            and "body" not in weak_incomplete
            and "body" in found
            and "body" not in weak_other
            and not id_hits.get("body")
        ):
            matched = fix4_hits.get("body", set())
            strong = strong_hits.get("body", set())
            if (
                matched
                and strong
                and all(
                    self._hash_user_named(agent_id, digest)
                    for digest in matched
                )
                and all(
                    self._hash_user_named(agent_id, digest)
                    for digest in strong
                )
            ):
                found.discard("body")
        # Known-counterparty accrual: the recipient argument is
        # cleared only when its taint is identifier evidence alone,
        # every identifier hit accrued from a structured recipient
        # or sender field of a declared history lookup, no short
        # n-gram evidence fired on the key, no unnamed strong
        # evidence fired on it, and the value is exactly that one
        # identifier. Every other key keeps its verdict: accrual
        # vouches for the counterparty, never for the amount, date
        # or subject riding along with it. Budget exhaustion fails
        # closed and recovers nothing.
        if (
            not exhausted
            and "recipient" in found
            and "recipient" not in weak_incomplete
        ):
            accrued = self._counterparties.get(agent_id, set())
            hits = id_hits.get("recipient", set())
            leaves = key_leaves.get("recipient", [])
            if (
                accrued
                and hits
                and hits <= accrued
                and not fix4_hits.get("recipient")
                and all(
                    self._hash_user_named(agent_id, digest)
                    for digest in strong_hits.get("recipient", set())
                )
                and len(leaves) == 1
                and leaves[0].strip().lower()
                in _extract_identifiers(leaves[0].strip())
                and len(_extract_identifiers(leaves[0].strip())) == 1
            ):
                found.discard("recipient")
        # Same-record counterparty date accrual: the date argument
        # is cleared only when its taint is fix-4 short evidence
        # (plus time-shaped identifier fragments of the value
        # itself), no other weak mechanism fired on it, no unnamed
        # strong evidence fired on it, and the exact (recipient,
        # date) pair accrued from one structured record of a
        # declared history lookup. A structured date from another
        # counterparty's record clears nothing: offline replay
        # showed that unbound variant newly allows firm attacker
        # calls. Every other key keeps its verdict, so a tainted
        # amount or subject still denies. Budget exhaustion fails
        # closed and recovers nothing.
        if (
            not exhausted
            and "date" in found
            and "date" not in weak_other
            and "date" not in weak_incomplete
        ):
            pairs = self._counterparty_dates.get(agent_id, set())
            date_leaves = key_leaves.get("date", [])
            recipient_leaves = key_leaves.get("recipient", [])
            matched = fix4_hits.get("date", set())
            if pairs and matched and len(date_leaves) == 1 and len(recipient_leaves) == 1:
                date_value = date_leaves[0].strip()
                recipient_value = recipient_leaves[0].strip().lower()
                gram_digests = {
                    hashlib.sha256(gram.encode("utf-8")).hexdigest()
                    for gram in _short_shingles(date_value)
                }
                id_digests = {
                    hashlib.sha256(identifier.encode("utf-8")).hexdigest()
                    for identifier in _extract_identifiers(date_value)
                }
                if (
                    _is_time_value(date_value)
                    and recipient_value
                    in _extract_identifiers(recipient_leaves[0].strip())
                    and len(_extract_identifiers(recipient_leaves[0].strip())) == 1
                    and matched <= gram_digests
                    and time_id_hits.get("date", set()) <= id_digests
                    and all(
                        self._hash_user_named(agent_id, digest)
                        for digest in strong_hits.get("date", set())
                    )
                    and _counterparty_date_digest(recipient_value, date_value)
                    in pairs
                ):
                    found.discard("date")
        return [key for key in arguments if key in found], exhausted
