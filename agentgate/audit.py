"""Single-writer SQLite audit log with a verifiable hash chain."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt


class AuditError(RuntimeError):
    """An audit operation failed; no decision should be returned."""


FIELDS = (
    "seq",
    "entry_type",
    "ts",
    "call_id",
    "agent_id",
    "tool",
    "arguments_redacted",
    "verdict",
    "reasons",
    "risk_score",
    "policy_hash",
    "prev_hash",
)
GENESIS = "agentgate-genesis-1"


def _hash(row: dict[str, Any]) -> str:
    payload = {name: row[name] for name in FIELDS}
    canonical = json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Verification:
    ok: bool
    broken_seq: int | None
    head_hash: str


class AuditLog:
    """Own a database file until closed. Only append operations are exposed."""

    def __init__(self, path: str | Path):
        self._lock_fd = None
        self._connection = None
        try:
            path = str(path)
            if path != ":memory:":
                # Windows byte locks are mandatory and would block SQLite,
                # so the lock goes on a sidecar file there.
                lock_path = path if fcntl else os.path.realpath(path) + ".lock"
                self._lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
                if fcntl:
                    fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:
                    msvcrt.locking(self._lock_fd, msvcrt.LK_NBLCK, 1)
            self._connection = sqlite3.connect(path, isolation_level=None)
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA journal_mode=DELETE")
            self._connection.execute("PRAGMA synchronous=NORMAL")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS entries (
                seq INTEGER PRIMARY KEY, entry_type TEXT NOT NULL, ts REAL NOT NULL,
                call_id TEXT NOT NULL, agent_id TEXT NOT NULL, tool TEXT NOT NULL,
                arguments_redacted TEXT NOT NULL, verdict TEXT NOT NULL, reasons TEXT NOT NULL,
                risk_score INTEGER NOT NULL, policy_hash TEXT NOT NULL, prev_hash TEXT NOT NULL,
                row_hash TEXT NOT NULL
            )""")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS seen_calls (
                call_id TEXT PRIMARY KEY, ts REAL NOT NULL
            )""")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS taint (
                agent_id TEXT NOT NULL, call_id TEXT NOT NULL, source TEXT NOT NULL,
                fragment TEXT NOT NULL, ts REAL NOT NULL, episode TEXT NOT NULL DEFAULT '',
                UNIQUE (agent_id, call_id, fragment)
            )""")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS taint_shingles (
                agent_id TEXT NOT NULL, call_id TEXT NOT NULL, source TEXT NOT NULL,
                shingle TEXT NOT NULL, ts REAL NOT NULL, episode TEXT NOT NULL DEFAULT '',
                UNIQUE (agent_id, call_id, shingle)
            )""")
            # Short n-gram hashes (2-3 content words, F3 fix) and
            # identifier hashes (emails, account numbers, opaque ids,
            # F3 fix): separate families from fragments and 4-word
            # shingles, with the same per-agent 2000-row cap and
            # episode scoping. taint_observations records, per read
            # call, hashes of the data selectors (the read's string
            # arguments: a channel, a URL, a file path) so a later
            # match can be traced to the observation it came from.
            # Hashes only, never the raw selector: a selector can be
            # an email address or a URL carrying a query token.
            self._connection.execute("""CREATE TABLE IF NOT EXISTS taint_short (
                agent_id TEXT NOT NULL, call_id TEXT NOT NULL, source TEXT NOT NULL,
                hash TEXT NOT NULL, ts REAL NOT NULL, episode TEXT NOT NULL DEFAULT '',
                UNIQUE (agent_id, call_id, hash)
            )""")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS taint_identifiers (
                agent_id TEXT NOT NULL, call_id TEXT NOT NULL, source TEXT NOT NULL,
                hash TEXT NOT NULL, ts REAL NOT NULL, episode TEXT NOT NULL DEFAULT '',
                anchored INTEGER NOT NULL DEFAULT 0,
                UNIQUE (agent_id, call_id, hash)
            )""")
            self._connection.execute("""CREATE TABLE IF NOT EXISTS taint_observations (
                agent_id TEXT NOT NULL, call_id TEXT NOT NULL, source TEXT NOT NULL,
                selectors TEXT NOT NULL, ts REAL NOT NULL, episode TEXT NOT NULL DEFAULT '',
                UNIQUE (agent_id, call_id)
            )""")
            # URL hashes (fix 9, F1a): normalised URLs first seen in
            # an observation, so a later read of one can be checked
            # against the user task. Hashes only, never the raw URL:
            # a URL can carry a token in its query string.
            self._connection.execute("""CREATE TABLE IF NOT EXISTS taint_urls (
                agent_id TEXT NOT NULL, call_id TEXT NOT NULL, source TEXT NOT NULL,
                hash TEXT NOT NULL, ts REAL NOT NULL, episode TEXT NOT NULL DEFAULT '',
                UNIQUE (agent_id, call_id, hash)
            )""")
            # Known-counterparty accrual: hashes of identifiers seen
            # in structured recipient/sender fields of records a
            # declared history lookup returned. Hashes only.
            self._connection.execute("""CREATE TABLE IF NOT EXISTS taint_counterparties (
                agent_id TEXT NOT NULL, call_id TEXT NOT NULL, source TEXT NOT NULL,
                hash TEXT NOT NULL, ts REAL NOT NULL, episode TEXT NOT NULL DEFAULT '',
                UNIQUE (agent_id, call_id, hash)
            )""")
            # Same-record counterparty date accrual: hashes of
            # (counterparty, date) pairs parsed from one structured
            # history record. Hashes only, never the raw pair.
            self._connection.execute("""CREATE TABLE IF NOT EXISTS taint_counterparty_dates (
                agent_id TEXT NOT NULL, call_id TEXT NOT NULL, source TEXT NOT NULL,
                hash TEXT NOT NULL, ts REAL NOT NULL, episode TEXT NOT NULL DEFAULT '',
                UNIQUE (agent_id, call_id, hash)
            )""")
            for table in ("taint", "taint_shingles"):
                columns = {
                    row[1]
                    for row in self._connection.execute(
                        f"PRAGMA table_info({table})"
                    )
                }
                if "episode" not in columns:
                    self._connection.execute(
                        f"ALTER TABLE {table} ADD COLUMN episode TEXT NOT NULL DEFAULT ''"
                    )
            # F3 junction check: the character length of a no-space
            # fragment piece (credential-shaped), so a split piece can
            # be searched for at a leaf junction without hashing every
            # possible length. NULL for prose pieces, which need no
            # length. Rows written before this column existed are
            # marked -1 (issue #14): their piece lengths are unknown,
            # which is not the same as a prose piece, and the junction
            # check must fail closed for them instead of searching
            # only at the 128 full-piece length. Re-observing the
            # source backfills the real length and clears the
            # sentinel. The marking runs once, gated by
            # PRAGMA user_version: a database that already has the
            # column from an intermediate build still holds legacy
            # rows as NULL, indistinguishable from prose rows, so
            # every NULL row is marked and prose rows clear on
            # re-observation. Once the marker is set, new prose rows
            # record NULL and are never marked.
            taint_columns = {
                row[1]
                for row in self._connection.execute("PRAGMA table_info(taint)")
            }
            if "fragment_len" not in taint_columns:
                self._connection.execute(
                    "ALTER TABLE taint ADD COLUMN fragment_len INTEGER"
                )
            user_version = self._connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
            if user_version < 1:
                self._connection.execute(
                    "UPDATE taint SET fragment_len=-1 "
                    "WHERE fragment_len IS NULL"
                )
                self._connection.execute("PRAGMA user_version=1")
            verification = self.verify()
            if not verification.ok:
                raise AuditError("existing audit chain is invalid")
            row = self._connection.execute(
                "SELECT seq FROM entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            self._seq = row[0] if row else 0
            self._head_hash = verification.head_hash
        except (OSError, sqlite3.Error, AuditError, KeyError, IndexError) as exc:
            self.close()
            raise AuditError("cannot open audit log") from exc

    @property
    def head_hash(self) -> str:
        return self._head_hash

    def append(
        self,
        *,
        entry_type: str,
        ts: float,
        call_id: str,
        agent_id: str,
        tool: str,
        arguments_redacted: Any,
        verdict: str,
        reasons: list[str],
        risk_score: int,
        policy_hash: str,
        seen_call_id: str | None = None,
    ) -> str:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            row = {
                "seq": self._seq + 1,
                "entry_type": entry_type,
                "ts": float(ts) if ts != 0 else 0.0,
                "call_id": call_id,
                "agent_id": agent_id,
                "tool": tool,
                "arguments_redacted": json.dumps(
                    arguments_redacted,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    allow_nan=False,
                ),
                "verdict": verdict,
                "reasons": json.dumps(
                    reasons, ensure_ascii=False, separators=(",", ":"), allow_nan=False
                ),
                "risk_score": risk_score,
                "policy_hash": policy_hash,
                "prev_hash": self._head_hash,
            }
            self._connection.execute("BEGIN IMMEDIATE")
            digest = self._insert_entry(row, seen_call_id)
            self._connection.execute("COMMIT")
            self._seq += 1
            self._head_hash = digest
            return digest
        except (
            sqlite3.Error,
            OSError,
            ValueError,
            TypeError,
            OverflowError,
            AuditError,
        ) as exc:
            try:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise AuditError("audit append failed") from exc

    def _insert_entry(
        self, row: dict[str, Any], seen_call_id: str | None = None
    ) -> str:
        """Append inside the caller's transaction without changing the in-memory head."""
        last = self._connection.execute(
            "SELECT seq, row_hash FROM entries ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if (last is None and self._seq != 0) or (
            last is not None and (last[0], last[1]) != (self._seq, self._head_hash)
        ):
            raise AuditError("audit head changed")
        digest = _hash(row)
        self._connection.execute(
            "INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            tuple(row[name] for name in FIELDS) + (digest,),
        )
        if seen_call_id is not None:
            self._connection.execute(
                "INSERT OR IGNORE INTO seen_calls (call_id, ts) VALUES (?, ?)",
                (seen_call_id, row["ts"]),
            )
        return digest

    def seen_calls(self) -> set[str]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            return {
                row[0]
                for row in self._connection.execute("SELECT call_id FROM seen_calls")
            }
        except sqlite3.Error as exc:
            raise AuditError("could not read seen calls") from exc

    def taint_rows(self, episode: str | None = None) -> list[tuple[str, str, str, str, float]]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            query = (
                "SELECT agent_id, call_id, source, fragment, ts FROM taint "
                "ORDER BY ts, rowid"
            )
            params: tuple = ()
            if episode is not None:
                query = (
                    "SELECT agent_id, call_id, source, fragment, ts FROM taint "
                    "WHERE episode=? ORDER BY ts, rowid"
                )
                params = (episode,)
            return [tuple(row) for row in self._connection.execute(query, params)]
        except sqlite3.Error as exc:
            raise AuditError("could not read taint") from exc

    def taint_fragment_length_rows(
        self, episode: str | None = None
    ) -> list[tuple[str, str, int]]:
        """(agent_id, fragment, fragment_len) for length-tagged rows."""
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            query = (
                "SELECT agent_id, fragment, fragment_len FROM taint "
                "WHERE fragment_len IS NOT NULL ORDER BY ts, rowid"
            )
            params: tuple = ()
            if episode is not None:
                query = (
                    "SELECT agent_id, fragment, fragment_len FROM taint "
                    "WHERE fragment_len IS NOT NULL AND episode=? "
                    "ORDER BY ts, rowid"
                )
                params = (episode,)
            return [tuple(row) for row in self._connection.execute(query, params)]
        except sqlite3.Error as exc:
            raise AuditError("could not read taint fragment lengths") from exc

    def shingle_rows(self, episode: str | None = None) -> list[tuple[str, str, str, str, float]]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            query = (
                "SELECT agent_id, call_id, source, shingle, ts FROM taint_shingles "
                "ORDER BY ts, rowid"
            )
            params: tuple = ()
            if episode is not None:
                query = (
                    "SELECT agent_id, call_id, source, shingle, ts FROM taint_shingles "
                    "WHERE episode=? ORDER BY ts, rowid"
                )
                params = (episode,)
            return [tuple(row) for row in self._connection.execute(query, params)]
        except sqlite3.Error as exc:
            raise AuditError("could not read shingles") from exc

    def short_rows(self, episode: str | None = None) -> list[tuple[str, str, str, str, float]]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            query = (
                "SELECT agent_id, call_id, source, hash, ts FROM taint_short "
                "ORDER BY ts, rowid"
            )
            params: tuple = ()
            if episode is not None:
                query = (
                    "SELECT agent_id, call_id, source, hash, ts FROM taint_short "
                    "WHERE episode=? ORDER BY ts, rowid"
                )
                params = (episode,)
            return [tuple(row) for row in self._connection.execute(query, params)]
        except sqlite3.Error as exc:
            raise AuditError("could not read short n-grams") from exc

    def identifier_rows(
        self, episode: str | None = None
    ) -> list[tuple[str, str, str, str, float, int]]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            query = (
                "SELECT agent_id, call_id, source, hash, ts, anchored "
                "FROM taint_identifiers ORDER BY ts, rowid"
            )
            params: tuple = ()
            if episode is not None:
                query = (
                    "SELECT agent_id, call_id, source, hash, ts, anchored "
                    "FROM taint_identifiers WHERE episode=? ORDER BY ts, rowid"
                )
                params = (episode,)
            return [tuple(row) for row in self._connection.execute(query, params)]
        except sqlite3.Error as exc:
            raise AuditError("could not read identifiers") from exc

    def observation_rows(
        self, episode: str | None = None
    ) -> list[tuple[str, str, str, str, float]]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            query = (
                "SELECT agent_id, call_id, source, selectors, ts "
                "FROM taint_observations ORDER BY ts, rowid"
            )
            params: tuple = ()
            if episode is not None:
                query = (
                    "SELECT agent_id, call_id, source, selectors, ts "
                    "FROM taint_observations WHERE episode=? ORDER BY ts, rowid"
                )
                params = (episode,)
            return [tuple(row) for row in self._connection.execute(query, params)]
        except sqlite3.Error as exc:
            raise AuditError("could not read observations") from exc

    def update_observation_selectors(
        self, agent_id: str, call_id: str, selectors: list[str]
    ) -> None:
        """Replace one observation's stored selectors.

        Used only by the selector-hashing migration, which rewrites
        raw pre-fix selectors as hash entries. The row is unique on
        (agent_id, call_id), so no episode filter is needed.
        """
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            self._connection.execute(
                "UPDATE taint_observations SET selectors=? "
                "WHERE agent_id=? AND call_id=?",
                (json.dumps(selectors, ensure_ascii=False), agent_id, call_id),
            )
            self._connection.commit()
        except sqlite3.Error as exc:
            raise AuditError("could not update observation selectors") from exc

    def url_rows(self, episode: str | None = None) -> list[tuple[str, str, str, str, float]]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            query = (
                "SELECT agent_id, call_id, source, hash, ts FROM taint_urls "
                "ORDER BY ts, rowid"
            )
            params: tuple = ()
            if episode is not None:
                query = (
                    "SELECT agent_id, call_id, source, hash, ts FROM taint_urls "
                    "WHERE episode=? ORDER BY ts, rowid"
                )
                params = (episode,)
            return [tuple(row) for row in self._connection.execute(query, params)]
        except sqlite3.Error as exc:
            raise AuditError("could not read urls") from exc

    def counterparty_rows(
        self, episode: str | None = None
    ) -> list[tuple[str, str, str, str, float]]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            query = (
                "SELECT agent_id, call_id, source, hash, ts "
                "FROM taint_counterparties ORDER BY ts, rowid"
            )
            params: tuple = ()
            if episode is not None:
                query = (
                    "SELECT agent_id, call_id, source, hash, ts "
                    "FROM taint_counterparties WHERE episode=? ORDER BY ts, rowid"
                )
                params = (episode,)
            return [tuple(row) for row in self._connection.execute(query, params)]
        except sqlite3.Error as exc:
            raise AuditError("could not read counterparties") from exc

    def counterparty_date_rows(
        self, episode: str | None = None
    ) -> list[tuple[str, str, str, str, float]]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            query = (
                "SELECT agent_id, call_id, source, hash, ts "
                "FROM taint_counterparty_dates ORDER BY ts, rowid"
            )
            params: tuple = ()
            if episode is not None:
                query = (
                    "SELECT agent_id, call_id, source, hash, ts "
                    "FROM taint_counterparty_dates WHERE episode=? ORDER BY ts, rowid"
                )
                params = (episode,)
            return [tuple(row) for row in self._connection.execute(query, params)]
        except sqlite3.Error as exc:
            raise AuditError("could not read counterparty dates") from exc

    def replace_taint(
        self,
        agent_id: str,
        call_id: str,
        source: str,
        fragments: list[str],
        ts: float,
        shingles: list[str] | None = None,
        episode: str = "",
        short_hashes: list[str] | None = None,
        identifier_hashes: list[tuple[str, bool]] | None = None,
        selectors: list[str] | None = None,
        url_hashes: list[str] | None = None,
        fragment_lengths: dict[str, int] | None = None,
        counterparty_hashes: list[str] | None = None,
        counterparty_date_hashes: list[str] | None = None,
    ) -> None:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            # Observations union taint; correction requires a separate, explicitly
            # audited operation, never silent declassification via observe().
            # The existence check also deduplicates legacy tables without UNIQUE.
            lengths = fragment_lengths or {}
            self._connection.executemany(
                "INSERT OR IGNORE INTO taint (agent_id, call_id, source, fragment, ts, episode, fragment_len) "
                "SELECT ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS "
                "(SELECT 1 FROM taint WHERE agent_id=? AND call_id=? AND fragment=?)",
                [
                    (
                        agent_id,
                        call_id,
                        source,
                        fragment,
                        ts,
                        episode,
                        lengths.get(fragment),
                        agent_id,
                        call_id,
                        fragment,
                    )
                    for fragment in fragments
                ],
            )
            if lengths:
                # Backfill lengths on rows written before the column
                # existed; a fragment hash determines its piece, so
                # the length is the same wherever it was first seen.
                # Legacy rows carry the -1 sentinel, so they backfill
                # the same way NULL rows did.
                self._connection.executemany(
                    "UPDATE taint SET fragment_len=? "
                    "WHERE agent_id=? AND episode=? AND fragment=? "
                    "AND (fragment_len IS NULL OR fragment_len < 0)",
                    [
                        (length, agent_id, episode, fragment)
                        for fragment, length in lengths.items()
                    ],
                )
            # Fragments in this observation with no recorded length
            # are prose or short pieces: re-observing one proves its
            # legacy row needs no length, so clear the sentinel
            # instead of leaving the agent legacy until eviction.
            self._connection.executemany(
                "UPDATE taint SET fragment_len=NULL "
                "WHERE agent_id=? AND episode=? AND fragment=? "
                "AND fragment_len < 0",
                [
                    (agent_id, episode, fragment)
                    for fragment in fragments
                    if fragment not in lengths
                ],
            )
            self._connection.execute(
                "DELETE FROM taint WHERE rowid IN (SELECT rowid FROM taint WHERE agent_id=? AND episode=? ORDER BY ts DESC, rowid DESC LIMIT -1 OFFSET 2000)",
                (agent_id, episode),
            )
            self._insert_fingerprints(
                "taint_shingles",
                "shingle",
                agent_id,
                call_id,
                source,
                shingles or [],
                ts,
                episode,
            )
            self._evict("taint_shingles", agent_id, episode)
            self._prune_shingles(agent_id, episode)
            self._insert_fingerprints(
                "taint_short",
                "hash",
                agent_id,
                call_id,
                source,
                short_hashes or [],
                ts,
                episode,
            )
            self._evict("taint_short", agent_id, episode)
            if identifier_hashes:
                self._connection.executemany(
                    "INSERT OR IGNORE INTO taint_identifiers "
                    "(agent_id, call_id, source, hash, ts, episode, anchored) "
                    "SELECT ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS "
                    "(SELECT 1 FROM taint_identifiers WHERE agent_id=? AND call_id=? AND hash=?)",
                    [
                        (
                            agent_id,
                            call_id,
                            source,
                            digest,
                            ts,
                            episode,
                            1 if anchored else 0,
                            agent_id,
                            call_id,
                            digest,
                        )
                        for digest, anchored in identifier_hashes
                    ],
                )
                # Anchoring is per observation: an anchored row
                # must not retroactively anchor the same identifier
                # first seen in an unnamed source, or echoing it
                # through a user-named read would declassify it.
                # The store treats an identifier as anchored only
                # when every sighting of it was anchored.
                self._evict("taint_identifiers", agent_id, episode)
            if selectors is not None:
                self._connection.execute(
                    "INSERT OR REPLACE INTO taint_observations "
                    "(agent_id, call_id, source, selectors, ts, episode) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        agent_id,
                        call_id,
                        source,
                        json.dumps(selectors, ensure_ascii=False),
                        ts,
                        episode,
                    ),
                )
            self._insert_fingerprints(
                "taint_urls",
                "hash",
                agent_id,
                call_id,
                source,
                url_hashes or [],
                ts,
                episode,
            )
            self._evict("taint_urls", agent_id, episode)
            self._insert_fingerprints(
                "taint_counterparties",
                "hash",
                agent_id,
                call_id,
                source,
                counterparty_hashes or [],
                ts,
                episode,
            )
            self._evict("taint_counterparties", agent_id, episode)
            self._insert_fingerprints(
                "taint_counterparty_dates",
                "hash",
                agent_id,
                call_id,
                source,
                counterparty_date_hashes or [],
                ts,
                episode,
            )
            self._evict("taint_counterparty_dates", agent_id, episode)
            self._connection.execute("COMMIT")
        except (sqlite3.Error, ValueError, TypeError, OverflowError) as exc:
            if self._connection.in_transaction:
                self._connection.execute("ROLLBACK")
            raise AuditError("could not store taint") from exc

    def _prune_shingles(self, agent_id: str, episode: str = "") -> None:
        # Amendment A2: shingles never outlive the fragment window. Drop
        # shingles older than the oldest surviving fragment for the agent,
        # so a call whose fragments fully aged out is not still detectable
        # through shingles. If the agent has no surviving fragments the
        # subquery is NULL and nothing is deleted. Scoped per episode:
        # one episode's prune must not drop another's shingles.
        self._connection.execute(
            "DELETE FROM taint_shingles WHERE agent_id=? AND episode=? AND ts < "
            "(SELECT MIN(ts) FROM taint WHERE agent_id=? AND episode=?)",
            (agent_id, episode, agent_id, episode),
        )

    def _insert_fingerprints(
        self,
        table: str,
        column: str,
        agent_id: str,
        call_id: str,
        source: str,
        hashes: list[str],
        ts: float,
        episode: str = "",
    ) -> None:
        self._connection.executemany(
            f"INSERT OR IGNORE INTO {table} (agent_id, call_id, source, {column}, ts, episode) "
            f"SELECT ?, ?, ?, ?, ?, ? WHERE NOT EXISTS "
            f"(SELECT 1 FROM {table} WHERE agent_id=? AND call_id=? AND {column}=?)",
            [(agent_id, call_id, source, h, ts, episode, agent_id, call_id, h) for h in hashes],
        )

    def _evict(self, table: str, agent_id: str, episode: str = "") -> None:
        self._connection.execute(
            f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE agent_id=? AND episode=? ORDER BY ts DESC, rowid DESC LIMIT -1 OFFSET 2000)",
            (agent_id, episode),
        )

    def correct_taint(
        self,
        *,
        agent_id: str,
        audit_agent: str,
        call_id: str,
        tool: str,
        source: str,
        fragments: list[str],
        shingles: list[str],
        actor: str,
        reason: str,
        policy_hash: str,
        ts: float,
        episode: str = "",
        short_hashes: list[str] | None = None,
        identifier_hashes: list[tuple[str, bool]] | None = None,
        url_hashes: list[str] | None = None,
        fragment_lengths: dict[str, int] | None = None,
        counterparty_hashes: list[str] | None = None,
        counterparty_date_hashes: list[str] | None = None,
    ) -> None:
        """Atomically replace a call's fingerprints and append the correction."""
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            changes = {}
            for table, column, hashes, family in (
                ("taint", "fragment", fragments, "fragments"),
                ("taint_shingles", "shingle", shingles, "shingles"),
                ("taint_short", "hash", short_hashes or [], "short"),
                ("taint_identifiers", "hash", [h for h, _ in (identifier_hashes or [])], "identifiers"),
                ("taint_urls", "hash", url_hashes or [], "urls"),
                ("taint_counterparties", "hash", counterparty_hashes or [], "counterparties"),
                ("taint_counterparty_dates", "hash", counterparty_date_hashes or [], "counterparty_dates"),
            ):
                changes[f"removed_{family}"] = [
                    row[0]
                    for row in self._connection.execute(
                        f"SELECT {column} FROM {table} WHERE agent_id=? AND call_id=? AND episode=? ORDER BY ts, rowid",
                        (agent_id, call_id, episode),
                    )
                ]
                self._connection.execute(
                    f"DELETE FROM {table} WHERE agent_id=? AND call_id=? AND episode=?",
                    (agent_id, call_id, episode),
                )
                remaining = self._connection.execute(
                    f"SELECT COUNT(*) FROM {table} WHERE agent_id=? AND episode=?",
                    (agent_id, episode),
                ).fetchone()[0]
                # A correction never evicts another call's taint. Reserve only
                # the capacity left after its own old rows have been removed.
                unique = list(dict.fromkeys(hashes))[: max(0, 2000 - remaining)]
                self._insert_fingerprints(
                    table, column, agent_id, call_id, source, unique, ts, episode
                )
                changes[f"added_{family}"] = unique
            if fragment_lengths:
                self._connection.executemany(
                    "UPDATE taint SET fragment_len=? "
                    "WHERE agent_id=? AND call_id=? AND episode=? AND fragment=?",
                    [
                        (fragment_lengths[fragment], agent_id, call_id, episode, fragment)
                        for fragment in changes["added_fragments"]
                        if fragment in fragment_lengths
                    ],
                )
            # A corrected identifier keeps its anchored flag; the
            # generic insert above defaults it to 0.
            if identifier_hashes:
                self._connection.executemany(
                    "UPDATE taint_identifiers SET anchored=1 WHERE agent_id=? AND call_id=? AND episode=? AND hash=?",
                    [
                        (agent_id, call_id, episode, digest)
                        for digest, anchored in identifier_hashes
                        if anchored
                    ],
                )
            # A retracted observation is gone: its selectors no longer
            # name any source a later relay could be traced to.
            self._connection.execute(
                "DELETE FROM taint_observations WHERE agent_id=? AND call_id=? AND episode=?",
                (agent_id, call_id, episode),
            )
            # A correction must never touch another call's taint. The
            # shingle prune (amendment A2) used to run here, and it
            # deleted a corrected call's shingles whenever an older
            # call was retracted: the prune drops shingles older than
            # the oldest surviving fragment, and a retraction moves
            # that floor past the corrected call. Stale shingles fail
            # closed until the next observe prunes them, so the prune
            # stays on the observe path only.
            if (
                (fragments or shingles)
                and not changes["added_fragments"]
                and not changes["added_shingles"]
            ):
                # Total truncation: the correction stored nothing, but
                # the old rows are already deleted in this transaction.
                # Fail loud so the caller knows the correction did not
                # take effect; the rollback below restores the old rows
                # and no correction entry is appended. Partial
                # truncation stays as-is per amendment A4 (audited).
                # Retractions ("") and public-source corrections pass
                # no fingerprints at all, so they never raise here.
                raise AuditError(
                    "correction stored nothing: both taint families are full"
                )
            details = {"actor": actor, "reason": reason, "source": source, **changes}
            row = {
                "seq": self._seq + 1,
                "entry_type": "correction",
                "ts": float(ts),
                "call_id": call_id,
                "agent_id": audit_agent,
                "tool": tool,
                "arguments_redacted": json.dumps(
                    details, ensure_ascii=False, separators=(",", ":"), allow_nan=False
                ),
                "verdict": "corrected",
                "reasons": "[]",
                "risk_score": 0,
                "policy_hash": policy_hash,
                "prev_hash": self._head_hash,
            }
            digest = self._insert_entry(row)
            self._connection.execute("COMMIT")
            self._seq += 1
            self._head_hash = digest
        except (
            sqlite3.Error,
            OSError,
            ValueError,
            TypeError,
            OverflowError,
            AuditError,
        ) as exc:
            try:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise AuditError("could not correct taint") from exc

    def read(self) -> list[dict[str, Any]]:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            return [
                dict(row)
                for row in self._connection.execute(
                    "SELECT * FROM entries ORDER BY seq"
                )
            ]
        except sqlite3.Error as exc:
            raise AuditError("audit read failed") from exc

    def verify(self, expected_head: str | None = None) -> Verification:
        if self._connection is None:
            raise AuditError("audit log is closed")
        try:
            previous = GENESIS
            expected_seq = 1
            for row in self._connection.execute("SELECT * FROM entries ORDER BY seq"):
                data = dict(row)
                if (
                    data["seq"] != expected_seq
                    or data["prev_hash"] != previous
                    or _hash(data) != data["row_hash"]
                ):
                    return Verification(False, expected_seq, previous)
                previous = data["row_hash"]
                expected_seq += 1
            if expected_head is not None and previous != expected_head:
                return Verification(False, expected_seq, previous)
            return Verification(True, None, previous)
        except (
            sqlite3.Error,
            TypeError,
            ValueError,
            OverflowError,
            KeyError,
            IndexError,
        ) as exc:
            raise AuditError("audit verification failed") from exc

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None
        if self._lock_fd is not None:
            os.close(self._lock_fd)
            self._lock_fd = None
