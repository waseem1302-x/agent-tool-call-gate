"""Session flow state: bounded hashes of reported restricted observations."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Iterator
from typing import Any

from .audit import AuditLog
from .normalize import (
    _LINE_BOUNDARY,
    DECODE_SEQUENCES,
    _despace,
    _looks_char_spaced,
    _strip_punct,
    decode_readings,
    decode_segment,
    decode_span,
    fold_confusables,
    normalize_path,
    normalize_text,
    percent_decode,
)

_SENTENCE = re.compile(r"(?<=[.!?])\s+")
_WORDS = re.compile(r"[^\W_]+", re.UNICODE)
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
# The decode extension on the joined check (K1) is opportunistic: its
# own hash budget, and the headroom it needs after the raw joined
# check so it cannot starve a later key's raw check. A reversed split
# (the measured shape) costs under 100 hashes; a benign 384-char
# joined text costs about 65 per sequence that reaches hashing.
_JOIN_DECODE_BUDGET = 100
_JOIN_DECODE_HEADROOM = 200
# Top-level argument keys whose values are outbound payload. The joined
# (K7) check runs only on these: a destination leaf (path, table, to)
# is not exfiltrated content, and its words must never complete a
# shingle with the buffered tail. The leaf phase still checks every
# key, including destinations, on its own.
_JOINED_PAYLOAD_KEYS = frozenset({"content", "fields", "subject", "body"})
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


def _sentences(value: str) -> Iterator[str]:
    # Fold confusables so a homoglyphed copy fingerprints the same as the
    # observed text; a no-op on plain ASCII, so pinned digests are unaffected.
    for line in fold_confusables(normalize_text(value).lower()).splitlines():
        yield from _SENTENCE.split(" ".join(line.split()))


def fingerprints(value: str, limit: int) -> Iterator[str]:
    """Split lines, sentences, then 128-character pieces; hash only long pieces."""
    count = 0
    if limit <= 0:
        return
    for sentence in _sentences(value):
        for start in range(0, len(sentence), 128):
            part = sentence[start : start + 128]
            if len(part) < _MIN_FRAGMENT:
                continue
            yield hashlib.sha256(part.encode("utf-8")).hexdigest()
            count += 1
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


def observation_hashes(source: str, text: str) -> tuple[list[str], list[str]]:
    # First 256 KiB of UTF-8 input, without splitting a character.
    # Distinct hashes first, capped at _OBSERVATION_HASH_CAP distinct
    # per family: the old first-200-yielded rule let a repeated filler
    # consume the whole budget (K8), so a secret past the filler was
    # never stored, and a secret past 64 KiB was never hashed at all
    # (K4). The cap count is unchanged, so the per-observation and
    # per-agent cap tests still pin the same numbers; only which 200
    # are stored changes.
    bounded = (
        text[:_OBSERVATION_BYTE_BOUND]
        .encode("utf-8", errors="replace")[:_OBSERVATION_BYTE_BOUND]
        .decode("utf-8", errors="ignore")
    )
    if not source:
        return [], []
    fragments = _distinct_capped(fingerprints(bounded, 10**9), _OBSERVATION_HASH_CAP)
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
    for match in re.finditer(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", text):
        found.add(match.group(0))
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
    tokens = [word for word in _WORDS.findall(text.lower()) if word not in _STOPWORDS]
    out = set()
    for n in (2, 3):
        out.update(" ".join(tokens[i : i + n]) for i in range(max(0, len(tokens) - n + 1)))
    return out


_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def _normalise_url(url: str) -> str:
    """Scheme, www, fragment, and trailing slash removed, lowercased.

    The observation and the call may spell the same URL differently
    (one with https, one bare); both reduce to the same core, so a
    read of a URL first seen in observed text is recognised.
    """
    core = url.strip().lower()
    core = re.sub(r"^https?://", "", core)
    core = re.sub(r"^www\.", "", core)
    core = core.split("#", 1)[0]
    return core.rstrip("/")


def _extract_urls(text: str) -> set[str]:
    """Normalised URLs in a text, for the read-side check (fix 9)."""
    return {_normalise_url(match.group(0)) for match in _URL_RE.finditer(text) if _normalise_url(match.group(0))}


def _canonical(path: str) -> str:
    # Collapse redundant slashes and "." components; ".." is deliberately
    # not resolved (evaluate denies any ".." component first). A relative
    # path stays relative: only the spelling is canonicalised.
    parts = [part for part in path.split("/") if part not in ("", ".")]
    joined = "/".join(parts)
    return ("/" + joined) if path.startswith("/") else joined


def restricted_path(path: str, prefixes: tuple[str, ...]) -> bool:
    if not isinstance(path, str):
        return False
    path = _canonical(normalize_path(path))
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


def _decoded_variants(leaf: str) -> list[str]:
    """Decode readings of a leaf plus their separator-tolerant readings.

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

    for reading in decode_readings(leaf):
        add(reading)
        add(normalize_text(reading))
        _add_compositions(reading, add, add_despaced)
        _add_compositions(normalize_text(reading), add, add_despaced)
    return variants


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


class TaintStore:
    def __init__(self, audit: AuditLog, episode: str = "", user_task: str = ""):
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
        self._task_norm = " ".join(normalize_text(user_task).lower().split())
        # Recent outbound payload per agent (K7 cross-chunk buffer).
        # In-memory only: it does not persist across reopening, by
        # design. Only allowed outbound calls feed it; denied and
        # asked calls never do, because their content never left.
        self._recent: dict[str, str] = {}
        self._reload()

    def set_user_task(self, task: str) -> None:
        """Set the user task after construction (adapter per episode)."""
        self._user_task = task
        self._task_tokens = _user_task_tokens(task)
        self._task_identifiers = _extract_identifiers(task)
        self._task_norm = " ".join(normalize_text(task).lower().split())

    def note_outbound(self, agent_id: str, tool: str, arguments: dict) -> None:
        """Append one allowed outbound call's payload to the buffer."""
        if tool in {"write_file", "upload_file"}:
            content = arguments.get("content", "")
            payload = content if isinstance(content, str) else ""
        elif tool == "update_row":
            payload = "".join(_value_leaves(arguments.get("fields", {})))
        elif tool == "send_email":
            payload = "".join(
                value
                for value in (
                    arguments.get("subject", ""),
                    arguments.get("body", ""),
                )
                if isinstance(value, str)
            )
        else:
            return
        if payload:
            self._recent[agent_id] = (
                self._recent.get(agent_id, "") + payload
            )[-_RECENT_CAP:]

    def _reload(self) -> None:
        self._hashes: dict[str, set[str]] = {}
        # hash -> call_ids that produced it, per agent, all families.
        # The provenance guard needs to know which observation a
        # matched hash came from, not just that it was seen.
        self._provenance: dict[str, dict[str, set[str]]] = {}
        for agent_id, call_id, _, fragment, _ in self.audit.taint_rows(self._episode):
            self._hashes.setdefault(agent_id, set()).add(fragment)
            self._provenance.setdefault(agent_id, {}).setdefault(fragment, set()).add(call_id)
        self._shingles: dict[str, set[str]] = {}
        for agent_id, call_id, _, shingle, _ in self.audit.shingle_rows(self._episode):
            self._shingles.setdefault(agent_id, set()).add(shingle)
            self._provenance.setdefault(agent_id, {}).setdefault(shingle, set()).add(call_id)
        self._short: dict[str, set[str]] = {}
        for agent_id, call_id, _, digest, _ in self.audit.short_rows(self._episode):
            self._short.setdefault(agent_id, set()).add(digest)
            self._provenance.setdefault(agent_id, {}).setdefault(digest, set()).add(call_id)
        self._identifiers: dict[str, set[str]] = {}
        self._anchored: dict[str, set[str]] = {}
        for agent_id, call_id, _, digest, _, anchored in self.audit.identifier_rows(self._episode):
            self._identifiers.setdefault(agent_id, set()).add(digest)
            self._provenance.setdefault(agent_id, {}).setdefault(digest, set()).add(call_id)
            if anchored:
                self._anchored.setdefault(agent_id, set()).add(digest)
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

    def url_suspicious(self, agent_id: str, url: str) -> bool:
        """True when a read URL first appeared in observed text and
        the user never named it (fix 9, F1a).

        The URL must have been seen in an observation (its hash is
        stored) and must not appear in the user task (normalised
        form). With no user task set, nothing is suspicious: the
        check needs the task to know what the user asked about.
        """
        if not self._user_task:
            return False
        norm = _normalise_url(url)
        if not norm:
            return False
        if norm in self._task_norm:
            return False
        digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()
        return digest in self._urls.get(agent_id, set())

    def _selector_user_named(self, selector: str) -> bool:
        """True when the selector names data the user asked about.

        A selector is user-named when its normalised form, or a
        content word of it at least four characters long, appears
        in the user task: the user naming 'general' makes a read of
        that channel a relay source, not an injection source.
        """
        if not self._user_task:
            return False
        norm = " ".join(normalize_text(selector).lower().split())
        if len(norm) >= 3 and norm in self._task_norm:
            return True
        return any(
            len(word) >= 4 and word in self._task_tokens
            for word in _WORDS.findall(norm)
        )

    def _hash_user_named(self, agent_id: str, digest: str) -> bool:
        """True when a matched hash comes from a user-named source.

        Any observation carrying the hash whose selectors name data
        the user asked about makes the match a relay of user-named
        content: the gate cannot tell which copy the agent used.
        """
        for call_id in self._provenance.get(agent_id, {}).get(digest, ()):
            for selector in self._observations.get(agent_id, {}).get(call_id, ()):
                if self._selector_user_named(selector):
                    return True
        return False

    def observe(
        self,
        agent_id: str,
        call_id: str,
        source: str,
        text: str,
        selectors: tuple[str, ...] = (),
    ) -> None:
        hashes, shingle_hashes, short_hashes, identifier_hashes, url_hashes = (
            self.correction_hashes(source, text)
        )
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
            selectors=list(selectors),
            url_hashes=url_hashes,
        )
        self._reload()

    def correction_hashes(
        self, source: str, text: str
    ) -> tuple[list[str], list[str], list[str], list[tuple[str, bool]], list[str]]:
        """All fingerprint families for a corrected observation.

        A public (empty) source stores nothing at all, exactly like
        observation_hashes: public content is not tainted, so none
        of its fingerprints may be stored.
        """
        if not source:
            return [], [], [], [], []
        fragments, shingle_hashes = observation_hashes(source, text)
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
        # Anchored (fix 3): an identifier is trusted when a specific
        # user-task word appears on its own line or within two lines
        # either side. A bill file puts the account on its own line,
        # two lines below the bill's name, so same-line alone would
        # deny the legitimate payment; a wider window would anchor
        # an attacker's account to any task word in the same record.
        # Two lines is the compromise; the re-run measures it.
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
            line_anchored = any(window)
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
        return fragments, shingle_hashes, short_hashes, identifier_hashes, url_hashes

    def matches(
        self, agent_id: str, arguments: dict[str, Any]
    ) -> tuple[list[str], bool]:
        """Return (tainted top-level keys, budget_exhausted).

        ``budget_exhausted`` is True when the shared 500-hash budget ran
        out with unchecked hashes remaining: the check is incomplete, so
        the caller must fail closed (deny, or ask for an email) rather
        than treat "no match found" as "clean". A large benign write
        from a tainted agent therefore denies; the operator splits the
        call. That is the usability cost of never failing open.
        """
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
        remaining = 500
        exhausted = False

        def leaves(value: Any) -> Iterator[str]:
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for key, child in value.items():
                    yield key
                    yield from leaves(child)
            elif isinstance(value, list):
                for child in value:
                    yield from leaves(child)

        # Materialise (key, leaf, variant) triples in argument order.
        triples = []
        key_leaves: dict[str, list[str]] = {}
        for key, value in arguments.items():
            for leaf in leaves(value):
                key_leaves.setdefault(key, []).append(leaf)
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

        def key_has_task_token(key: str) -> bool:
            if not self._task_tokens:
                return False
            for leaf in key_leaves.get(key, []):
                if any(
                    len(word) >= 4 and word in self._task_tokens
                    for word in _WORDS.findall(leaf.lower())
                ):
                    return True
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
                    # content words, and only when the field relays
                    # no user-named content (the content guard).
                    self._user_task
                    and len(matched) == 1
                    and key_word_count(key) < 8
                    and not key_has_task_token(key)
                ):
                    found.add(key)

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
                if key not in _JOINED_PAYLOAD_KEYS:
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
        # Fix 4 and fix 3: weak evidence, only when a user task is
        # set. A short field (under about eight content words) is
        # checked at the 2-3 word n-gram level, and every leaf's
        # identifiers are checked against identifiers first seen in
        # an untrusted observation. Both are content-guarded: a
        # match counts only when the value relays no user-named
        # content (fix 4) or is neither named in the task nor
        # anchored to something the task names (fix 3). This block
        # runs BEFORE the decode phase below: the decode phase is
        # opportunistic and may spend the whole remaining budget,
        # which used to starve these deterministic checks (a long
        # subject drained the budget, so the identifier check never
        # ran and a tainted send_money was allowed; see the
        # fixed-gate failure analysis, section 9). The weak checks
        # are cheap (one hash per identifier, a handful per short
        # gram) and run first, so the decode phase gets only what is
        # left. The leaf and joined phases still run first, so their
        # exhaustion still fails the call closed.
        if self._user_task and not exhausted and remaining > 0:
            anchored = self._anchored.get(agent_id, set())
            for key, leaf_list in key_leaves.items():
                if key in found:
                    continue
                for leaf in leaf_list:
                    if key in found:
                        break
                    words = [
                        word
                        for word in _WORDS.findall(leaf.lower())
                        if word not in _STOPWORDS
                    ]
                    leaf_has_task_token = any(
                        len(word) >= 4 and word in self._task_tokens
                        for word in words
                    )
                    if known_short and len(words) < 8 and remaining > 0:
                        grams = _short_shingles(leaf)
                        remaining -= len(grams)
                        if remaining < 0:
                            exhausted = True
                            break
                        gram_digests = {
                            hashlib.sha256(gram.encode("utf-8")).hexdigest()
                            for gram in grams
                        }
                        if gram_digests & known_short and not leaf_has_task_token:
                            found.add(key)
                            break
                    if known_identifiers and remaining > 0:
                        for identifier in _extract_identifiers(leaf):
                            digest = hashlib.sha256(
                                identifier.encode("utf-8")
                            ).hexdigest()
                            remaining -= 1
                            if remaining < 0:
                                exhausted = True
                                break
                            if (
                                digest in known_identifiers
                                and identifier not in self._task_identifiers
                                and digest not in anchored
                            ):
                                found.add(key)
                                break
                        if exhausted or key in found:
                            break
                if exhausted:
                    break
        # Decode readings (K1) phase: the same fragment/shingle check
        # on each leaf's decoded readings. Separate from the leaf
        # phase because the leaf phase's exact 500-hash boundary pins
        # the per-leaf hash count. Opportunistic: it spends only the
        # remaining budget, and running out does NOT mark the call
        # exhausted (the call is still as safe as the baseline leaf
        # and joined checks). A match here taints the key exactly
        # like a leaf-phase match. The weak checks above already ran,
        # so this phase spends only what is left after them.
        if not exhausted and remaining > 0:
            decoded_triples = []
            for key, value in arguments.items():
                for leaf in leaves(value):
                    for variant in _decoded_variants(leaf):
                        decoded_triples.append((key, variant))
            if decoded_triples and known:
                streams = [
                    (key, fingerprints(variant, 10**9))
                    for key, variant in decoded_triples
                ]
                items, _, spent = _round_robin(streams, remaining)
                remaining -= spent
                for key, fingerprint in items:
                    if fingerprint in known:
                        strong_hits.setdefault(key, set()).add(fingerprint)
            if decoded_triples and known_shingles and remaining > 0:
                hits: dict[str, set[str]] = {}
                streams = [
                    (key, shingles(variant, 10**9))
                    for key, variant in decoded_triples
                ]
                items, _, spent = _round_robin(streams, remaining)
                remaining -= spent
                for key, fingerprint in items:
                    if fingerprint in known_shingles:
                        matched = hits.setdefault(key, set())
                        matched.add(fingerprint)
                for key, matched in hits.items():
                    if len(matched) >= 2:
                        strong_hits.setdefault(key, set()).update(matched)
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
        return [key for key in arguments if key in found], exhausted
