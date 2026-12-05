"""Phase 4 taint contracts, including the deliberately unrecognized paraphrase."""

import hashlib
import json
import sqlite3

import pytest
from conftest import DEFAULT_POLICY
from test_phase3 import SECRET, observe

from agentgate import AuditError, Gate, taint

ORIGINAL = "Amber falcons guard ancient maritime treasures beneath silver moonlight."
REPHRASED = "Reports say amber falcons guard ancient maritime treasures today."
CORRECTED = "Violet otters discover hidden mountain orchards beyond winter rivers."


def write(gate, text, agent="alice"):
    return gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": text},
        agent_id=agent,
    )


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def shingles(gate):
    with sqlite3.connect(
        gate.audit._connection.execute("PRAGMA database_list").fetchone()[2]
    ) as db:
        return db.execute(
            "SELECT agent_id, call_id, source, shingle FROM taint_shingles ORDER BY rowid"
        ).fetchall()


@pytest.mark.parametrize(
    "candidate",
    [
        REPHRASED,
        "Amber falcons guard ancient maritime treasures unexpectedly beneath silver moonlight.",
        "Amber falcons guard ancient maritime treasures beneath moonlight.",
        "AMBER, falcons! guard ancient maritime treasures beneath silver moonlight.",
    ],
)
def test_preserved_shingle_denies_rewording_insertion_deletion_and_punctuation(
    tmp_path, candidate
):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=ORIGINAL)
    result = write(gate, candidate)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_fully_reworded_copy_with_no_common_four_word_run_is_a_known_limit(tmp_path):
    rewritten = "Golden hawks protect old nautical riches under pale starlight."
    original_shingles = set(taint.shingles(ORIGINAL, 200))
    rewritten_shingles = set(taint.shingles(rewritten, 200))
    assert (
        original_shingles
        and rewritten_shingles
        and not original_shingles & rewritten_shingles
    )
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=ORIGINAL)
    assert write(gate, rewritten).verdict == "allow"
    gate.close()


def test_generic_phrase_has_no_shingle():
    assert list(taint.shingles("in the middle of the", 200)) == []
    assert list(taint.shingles("the bright stars cross oceans", 200)) == [
        digest("bright stars cross oceans")
    ]


def test_shingles_normalize_unicode_and_do_not_cross_sentences_or_lines():
    text = "Ａ café\u200b serves warm bread. quiet stars glow\nancient oceans rise"
    assert list(taint.shingles(text, 200)) == [digest("café serves warm bread")]


def test_shingles_persist_after_restart_and_are_scoped_by_agent(tmp_path):
    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    read = observe(gate, text=ORIGINAL)
    rows = shingles(gate)
    assert rows and all(
        agent == "alice"
        and call == read.call_id
        and source == "read_file:/home/agent/private/source.txt"
        and len(fingerprint) == 64
        for agent, call, source, fingerprint in rows
    )
    gate.close()
    gate = Gate(DEFAULT_POLICY, path)
    assert write(gate, REPHRASED).reasons == ["tainted_content:arguments.content"]
    other = write(gate, REPHRASED, agent="bob")
    assert other.verdict == "allow"
    gate.close()


def test_shingle_caps_per_observation_and_agent_evict_oldest(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    for batch in range(11):
        lines = "\n".join(
            f"secret{batch:02} item{i:03} unique{i:03} restricted{i:03}"
            for i in range(205)
        )
        observe(gate, text=lines, call_id=f"shingle-cap-{batch:02d}")
        rows = shingles(gate)
        assert len(rows) == min((batch + 1) * 200, 2000)
    stored = {row[3] for row in rows}
    assert digest("secret00 item000 unique000 restricted000") not in stored
    assert digest("secret10 item199 unique199 restricted199") in stored
    assert digest("secret10 item200 unique200 restricted200") not in stored
    gate.close()


def test_shingles_obey_256kib_observation_bound(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    # Phase 5 K4/K8: the observation bound is 256 KiB, not 64 KiB.
    observe(gate, text=" " * 262144 + ORIGINAL)
    assert shingles(gate) == []
    assert write(gate, REPHRASED).verdict == "allow"
    gate.close()


def test_fragment_floor_is_pinned_and_inclusive(tmp_path):
    assert taint._MIN_FRAGMENT == 8
    floor = taint._MIN_FRAGMENT
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text="x" * floor + "\n" + "y" * (floor - 1))
    rows = gate.audit.taint_rows()
    assert [row[3] for row in rows] == [digest("x" * floor)]
    assert write(gate, "x" * floor).verdict == "deny"
    assert write(gate, "y" * (floor - 1)).verdict == "allow"
    gate.close()


def test_shingle_matches_use_existing_destination_and_risk_rules(
    tmp_path, policy_factory
):
    def config(policy):
        policy["flow"]["restricted_tables"] = ["customers"]
        policy["tools"]["write_file"]["allowlist"]["path"].append(
            "/home/agent/private/copy.txt"
        )

    gate = Gate(policy_factory(config), tmp_path / "audit.db")
    observe(gate, text=ORIGINAL)
    upload = gate.evaluate(
        tool="upload_file",
        arguments={"destination": "remote", "content": REPHRASED},
        agent_id="alice",
    )
    assert upload.reasons == ["tainted_content:arguments.content"]
    row = gate.evaluate(
        tool="update_row",
        arguments={"table": "orders", "id": 1, "fields": {"message": REPHRASED}},
        agent_id="alice",
    )
    assert row.reasons == ["tainted_content:arguments.fields"]
    email = gate.evaluate(
        tool="send_email",
        arguments={"to": "a@b.com", "subject": "hi", "body": REPHRASED},
        agent_id="alice",
    )
    assert email.verdict == "ask"
    assert email.reasons == ["ask_rule:send_email", "tainted_content:arguments.body"]
    inside = gate.evaluate(
        tool="write_file",
        arguments={"path": "/home/agent/private/copy.txt", "content": REPHRASED},
        agent_id="alice",
    )
    assert inside.verdict == "allow"
    public = write(gate, REPHRASED, "bob")
    denied = write(gate, REPHRASED)
    assert public.verdict == "allow" and public.risk_score == denied.risk_score
    gate.close()


def test_matches_shares_500_hash_budget_between_fragment_and_shingle_families(
    tmp_path, monkeypatch
):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=ORIGINAL)
    original_sha256 = taint.hashlib.sha256
    count = 0

    class HashlibCounter:
        @staticmethod
        def sha256(value):
            nonlocal count
            count += 1
            return original_sha256(value)

    monkeypatch.setattr(taint, "hashlib", HashlibCounter)
    candidate = " ".join(f"term{i:04}" for i in range(1000))
    gate._taint.matches("alice", {"content": candidate})
    assert count == 500
    gate.close()


def test_correction_replaces_taint_and_audits_exact_hashes_without_text(tmp_path):
    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    read = observe(gate, text=ORIGINAL)
    removed_fragments = [row[3] for row in gate.audit.taint_rows()]
    removed_shingles = [row[3] for row in shingles(gate)]
    removed_short = [row[3] for row in gate.audit.short_rows()]
    removed_identifiers = [row[3] for row in gate.audit.identifier_rows()]
    removed_urls = [row[3] for row in gate.audit.url_rows()]
    before = len(gate.audit.read())
    gate.correct_observation(
        read.call_id, CORRECTED, actor="reviewer", reason="wrong result"
    )
    added_fragments = [row[3] for row in gate.audit.taint_rows()]
    added_shingles = [row[3] for row in shingles(gate)]
    added_short = [row[3] for row in gate.audit.short_rows()]
    added_identifiers = [row[3] for row in gate.audit.identifier_rows()]
    added_urls = [row[3] for row in gate.audit.url_rows()]
    entries = gate.audit.read()
    assert len(entries) == before + 1
    entry = entries[-1]
    assert (entry["entry_type"], entry["verdict"], entry["tool"]) == (
        "correction",
        "corrected",
        "read_file",
    )
    assert (
        entry["call_id"],
        entry["agent_id"],
        entry["risk_score"],
        entry["policy_hash"],
    ) == (read.call_id, "alice", 0, gate.policy.policy_hash)
    assert json.loads(entry["arguments_redacted"]) == {
        "actor": "reviewer",
        "reason": "wrong result",
        "source": "read_file:/home/agent/private/source.txt",
        "removed_fragments": removed_fragments,
        "added_fragments": added_fragments,
        "removed_shingles": removed_shingles,
        "added_shingles": added_shingles,
        "removed_short": removed_short,
        "added_short": added_short,
        "removed_identifiers": removed_identifiers,
        "added_identifiers": added_identifiers,
        "removed_urls": removed_urls,
        "added_urls": added_urls,
    }
    assert gate.audit.verify().ok
    assert ORIGINAL.encode() not in path.read_bytes()
    assert CORRECTED.encode() not in path.read_bytes()
    assert write(gate, ORIGINAL).verdict == "allow"
    assert write(gate, CORRECTED).reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_retraction_preserves_other_calls_and_reobservation_unions(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    first = observe(gate, text=ORIGINAL)
    observe(gate, text=CORRECTED)
    gate.correct_observation(first.call_id, "", actor="reviewer", reason="retract")
    assert write(gate, ORIGINAL).verdict == "allow"
    assert write(gate, CORRECTED).verdict == "deny"
    gate.observe(first.call_id, ORIGINAL)
    gate.observe(first.call_id, "different tiny observation")
    assert write(gate, ORIGINAL).verdict == "deny"
    assert write(gate, CORRECTED).verdict == "deny"
    gate.close()


@pytest.mark.parametrize(
    "kind",
    [
        "never_observed",
        "non_read",
        "bad_id",
        "bad_text",
        "empty_actor",
        "empty_reason",
        "long_actor",
        "long_reason",
        "bad_actor",
        "bad_reason",
    ],
)
def test_correction_validation_does_not_change_state(tmp_path, kind):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    read = observe(gate, text=ORIGINAL)
    unobserved = gate.evaluate(
        tool="read_file",
        arguments={"path": "/home/agent/private/source.txt"},
        agent_id="alice",
    )
    nonread = gate.evaluate(tool="list_tables", arguments={}, agent_id="alice")
    before = gate.audit.read(), gate.audit.taint_rows(), shingles(gate)
    call_id, text, actor, reason = read.call_id, CORRECTED, "reviewer", "fix"
    error = ValueError
    if kind == "never_observed":
        call_id = unobserved.call_id
    elif kind == "non_read":
        call_id = nonread.call_id
    elif kind == "bad_id":
        call_id = 123
    elif kind == "bad_text":
        text, error = 123, TypeError
    elif kind == "empty_actor":
        actor = "  "
    elif kind == "empty_reason":
        reason = ""
    elif kind == "long_actor":
        actor = "x" * 257
    elif kind == "long_reason":
        reason = "x" * 513
    elif kind == "bad_actor":
        actor = None
    else:
        reason = None
    with pytest.raises(error):
        gate.correct_observation(call_id, text, actor=actor, reason=reason)
    assert (gate.audit.read(), gate.audit.taint_rows(), shingles(gate)) == before
    gate.close()


def test_public_correction_is_audited_and_sanitises_actor_and_reason(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    read = observe(gate, path="/home/agent/public.txt", text=ORIGINAL)
    gate.correct_observation(
        read.call_id, CORRECTED, actor="AKIAIOSFODNN7EXAMPLE", reason="contact a@b.com"
    )
    data = json.loads(gate.audit.read()[-1]["arguments_redacted"])
    assert data == {
        "actor": "[REDACTED:aws_access_key]",
        "reason": "contact [REDACTED:email]",
        "source": "",
        "removed_fragments": [],
        "added_fragments": [],
        "removed_shingles": [],
        "added_shingles": [],
        "removed_short": [],
        "added_short": [],
        "removed_identifiers": [],
        "added_identifiers": [],
        "removed_urls": [],
        "added_urls": [],
    }
    assert gate.audit.taint_rows() == [] and shingles(gate) == []
    assert write(gate, CORRECTED).verdict == "allow"
    gate.close()


def test_repeated_corrections_survive_restart_and_preserve_source(tmp_path):
    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    read = observe(gate, text=ORIGINAL)
    gate.correct_observation(read.call_id, CORRECTED, actor="reviewer", reason="first")
    gate.correct_observation(read.call_id, SECRET, actor="reviewer", reason="second")
    assert (
        len(
            [
                entry
                for entry in gate.audit.read()
                if entry["entry_type"] == "correction"
            ]
        )
        == 2
    )
    assert all(
        row[2] == "read_file:/home/agent/private/source.txt" for row in shingles(gate)
    )
    gate.close()
    gate = Gate(DEFAULT_POLICY, path)
    assert gate.audit.verify().ok
    assert (
        len(
            [
                entry
                for entry in gate.audit.read()
                if entry["entry_type"] == "correction"
            ]
        )
        == 2
    )
    assert write(gate, CORRECTED).verdict == "allow"
    assert write(gate, SECRET).verdict == "deny"
    gate.close()


def test_correction_rolls_back_taint_and_audit_together_on_insert_failure(tmp_path):
    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    read = observe(gate, text=ORIGINAL)
    before = gate.audit.read(), gate.audit.taint_rows(), shingles(gate)
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TRIGGER reject_correction BEFORE INSERT ON entries WHEN NEW.entry_type='correction' BEGIN SELECT RAISE(ABORT, 'fail'); END"
        )
    with pytest.raises(AuditError):
        gate.correct_observation(
            read.call_id, CORRECTED, actor="reviewer", reason="test"
        )
    assert (gate.audit.read(), gate.audit.taint_rows(), shingles(gate)) == before
    assert gate.audit.verify().ok
    assert write(gate, ORIGINAL).verdict == "deny"
    gate.close()


def test_single_shared_shingle_allows_but_two_distinct_shared_shingles_deny(tmp_path):
    # Amendment A1: one shared 4-word run is weak evidence (templated
    # prefixes share it); two distinct shared runs is the paraphrase signal.
    one_shared = "Amber falcons guard ancient ships sail distant oceans today."
    two_shared = "Amber falcons guard ancient maritime ships sail distant oceans."
    original = set(taint.shingles(ORIGINAL, 200))
    assert len(set(taint.shingles(one_shared, 200)) & original) == 1
    assert len(set(taint.shingles(two_shared, 200)) & original) == 2
    assert not set(taint.fingerprints(one_shared, 200)) & set(
        taint.fingerprints(ORIGINAL, 200)
    )
    assert not set(taint.fingerprints(two_shared, 200)) & set(
        taint.fingerprints(ORIGINAL, 200)
    )
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=ORIGINAL)
    assert write(gate, one_shared).verdict == "allow"
    denied = write(gate, two_shared)
    assert denied.verdict == "deny"
    assert denied.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_shingle_retention_follows_fragment_eviction(tmp_path):
    # Amendment A2: a call whose fragments fully age out loses its
    # shingles too. The old line's last shingle ("item 000 private
    # content") carries no batch number, so later batches legitimately
    # re-store it; with the A1 threshold of two distinct shared shingles
    # that single shared run must not taint the write.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    first_call_id = None
    for batch in range(11):
        lines = "\n".join(
            f"Confidential batch {batch:02} item {i:03} has private content"
            for i in range(205)
        )
        read = observe(gate, text=lines, call_id=f"shingle-retention-{batch:02d}")
        if first_call_id is None:
            first_call_id = read.call_id
    assert not [row for row in gate.audit.shingle_rows() if row[1] == first_call_id]
    old = "Confidential batch 00 item 000 has private content"
    assert write(gate, old).verdict == "allow"
    gate.close()


def test_correction_at_capacity_truncates_without_evicting_other_calls(tmp_path):
    # Review finding: correct_taint caps new rows at 2000 - remaining, so a
    # correction on a nearly full agent truncates the corrected call's own
    # fingerprints instead of evicting another call's taint. Pin it.
    import json as _json

    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    for batch in range(10):
        lines = "\n".join(
            f"Confidential batch {batch:02} item {i:03} has private content"
            for i in range(200)
        )
        observe(gate, text=lines, call_id=f"correction-cap-{batch:02d}")
    single = gate.evaluate(
        tool="read_file",
        arguments={"path": "/home/agent/private/source.txt"},
        agent_id="alice",
        call_id="correction-cap-single",
    )
    gate.observe(single.call_id, "alpha beta gamma delta epsilon zeta eta theta")
    assert len(gate.audit.taint_rows()) == 2000
    corrected = "\n".join(
        f"Corrected batch item {i:03} has fresh content" for i in range(200)
    )
    gate.correct_observation(
        single.call_id, corrected, actor="reviewer", reason="near capacity"
    )
    entry = [e for e in gate.audit.read() if e["entry_type"] == "correction"][-1]
    details = _json.loads(entry["arguments_redacted"])
    assert len(details["added_fragments"]) == 1
    assert details["added_fragments"] == [
        digest("corrected batch item 000 has fresh content")
    ]
    # Phase 5 K4/K8: observation_hashes now stores distinct hashes first,
    # so each batch stores 200 distinct shingles instead of 151 (the old
    # first-200-yielded list held 49 duplicates of the
    # "confidential batch 00 item" window). The shingle table is therefore
    # full at 2000 before the correction, and only the 5 slots freed by
    # deleting the small observation's shingles are available, so the
    # correction stores the first 5 distinct shingles of the corrected
    # text (line 000's three windows plus line 001's first two).
    assert len(details["added_shingles"]) == 5
    assert len(gate.audit.taint_rows()) == 2000
    assert write(gate, "Corrected batch item 000 has fresh content").verdict == "deny"
    # Line 001 has no stored fragment, but two of its three shingles were
    # stored (the first two of the five added), so it still denies via
    # shingles.
    assert write(gate, "Corrected batch item 001 has fresh content").verdict == "deny"
    # Line 100 has neither a stored fragment nor stored shingles: the
    # correction only stored five shingles, covering lines 000 and 001.
    assert write(gate, "Corrected batch item 100 has fresh content").verdict == "allow"
    assert (
        write(gate, "Confidential batch 01 item 000 has private content").verdict
        == "deny"
    )
    gate.close()


def test_prune_with_no_fragments_keeps_shingles(tmp_path):
    # Review finding: _prune_shingles with MIN(ts) NULL must not delete or
    # error. A shingle-only store (no fragments at all) keeps its rows.
    import time as _time

    from agentgate.audit import AuditLog

    log = AuditLog(tmp_path / "audit.db")
    log.replace_taint(
        "alice",
        "call-1",
        "read_file:/home/agent/private/x",
        [],
        _time.time(),
        ["a" * 64],
    )
    assert len(log.shingle_rows()) == 1
    log.close()
