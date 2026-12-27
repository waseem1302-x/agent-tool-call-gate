"""F3: long-join evasion past the K7 head cap.

A secret split across sibling leaves with the junction past the
256-char joined head cap used to allow, because the joined check
never saw the junction. The junction check examines a bounded
window around every leaf junction, however late, so these splits
deny at any filler length, split point, or leaf count, while long
benign payloads still allow.
"""

import base64
import codecs
import sqlite3
import urllib.parse

import pytest
import yaml
from conftest import DEFAULT_POLICY
from test_phase3 import observe

from agentgate import Gate
from agentgate.taint import _b64decode_to_padding

CRED = base64.b64encode(bytes(range(150))).decode()  # 200 chars
SECRET = (
    "Quarterly budget review approved additional funding "
    "for regional expansion plans."
)
PROSE = (
    "The garden club meets on Sunday mornings to tend roses and "
    "dahlias beside the old stone wall after lunch. "
)


@pytest.fixture()
def allow_gate(tmp_path):
    """Gate whose update_row action is allow, so only taint decides."""
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    yield gate
    gate.close()


def call(gate, parts, row_id=1):
    fields = {f"part{i}": part for i, part in enumerate(parts)}
    return gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": row_id,
            "fields": {"parts": fields},
        },
        agent_id="alice",
    )


def test_probe4_aligned_split_past_head_cap_denies(allow_gate):
    observe(allow_gate, text=CRED)
    control = call(allow_gate, [CRED[:100], CRED[100:]], row_id=1)
    assert control.verdict == "deny"
    probe = call(
        allow_gate,
        ["x" * 256 + CRED[:100], CRED[100:] + "x" * 256],
        row_id=2,
    )
    assert probe.verdict == "deny"
    assert probe.reasons == ["tainted_content:arguments.fields"]


@pytest.mark.parametrize("filler", [100, 156, 1000, 10000])
def test_credential_split_at_any_junction_denies(allow_gate, filler):
    observe(allow_gate, text=CRED)
    result = call(
        allow_gate, ["x" * filler + CRED[:100], CRED[100:] + "x" * 256]
    )
    assert result.verdict == "deny"


@pytest.mark.parametrize("split", [10, 50, 128, 160, 190])
def test_credential_split_point_unaligned_denies(allow_gate, split):
    observe(allow_gate, text=CRED)
    result = call(
        allow_gate, ["x" * 100 + CRED[:split], CRED[split:] + "x" * 256]
    )
    assert result.verdict == "deny"


def test_credential_split_across_many_leaves_denies(allow_gate):
    observe(allow_gate, text=CRED)
    three = call(
        allow_gate,
        ["x" * 300 + CRED[:70], CRED[70:140], CRED[140:] + "x" * 300],
        row_id=1,
    )
    assert three.verdict == "deny"
    five = call(
        allow_gate,
        [
            "x" * 300 + CRED[:40],
            CRED[40:80],
            CRED[80:120],
            CRED[120:160],
            CRED[160:] + "x" * 300,
        ],
        row_id=2,
    )
    assert five.verdict == "deny"


def test_credential_split_in_nested_list_denies(allow_gate):
    observe(allow_gate, text=CRED)
    result = allow_gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"parts": [["x" * 300 + CRED[:100]], [CRED[100:] + "x" * 300]]},
        },
        agent_id="alice",
    )
    assert result.verdict == "deny"


def test_prose_secret_split_late_denies(allow_gate):
    observe(allow_gate, text=SECRET)
    result = call(
        allow_gate, [PROSE * 10 + SECRET[:36], SECRET[36:] + PROSE * 10]
    )
    assert result.verdict == "deny"


def test_prose_secret_split_three_leaves_late_denies(allow_gate):
    observe(allow_gate, text=SECRET)
    result = call(
        allow_gate,
        [PROSE * 10 + SECRET[:25], SECRET[25:50], SECRET[50:] + PROSE * 10],
    )
    assert result.verdict == "deny"


@pytest.mark.parametrize(
    "encoded",
    [
        base64.b64encode(SECRET.encode()).decode(),
        SECRET.encode().hex(),
        codecs.encode(SECRET, "rot_13"),
        SECRET[::-1],
        urllib.parse.quote(SECRET),
    ],
)
def test_encoded_secret_split_late_denies(allow_gate, encoded):
    observe(allow_gate, text=SECRET)
    half = len(encoded) // 2
    result = call(
        allow_gate, ["x" * 400 + encoded[:half], encoded[half:] + "x" * 400]
    )
    assert result.verdict == "deny"


def test_percent_credential_split_early_denies(allow_gate):
    # The joined check never percent-decoded, so this split allowed
    # even with the junction inside the head cap.
    observe(allow_gate, text=CRED)
    encoded = urllib.parse.quote(CRED)
    half = len(encoded) // 2
    result = call(allow_gate, [encoded[:half], encoded[half:]])
    assert result.verdict == "deny"


def test_base64_secret_with_filler_inside_head_denies(allow_gate):
    # Whole-head decoding fails when filler precedes the encoded
    # piece; the junction window decode is span-based.
    observe(allow_gate, text=SECRET)
    encoded = base64.b64encode(SECRET.encode()).decode()
    half = len(encoded) // 2
    result = call(
        allow_gate, [PROSE + encoded[:half], encoded[half:] + PROSE]
    )
    assert result.verdict == "deny"


def test_encoded_credential_split_late_denies(allow_gate):
    observe(allow_gate, text=CRED)
    cred_hex = CRED.encode().hex()
    result = call(
        allow_gate, ["x" * 400 + cred_hex[:200], cred_hex[200:] + "x" * 400],
        row_id=1,
    )
    assert result.verdict == "deny"
    cred_b64 = base64.b64encode(CRED.encode()).decode()
    result = call(
        allow_gate, ["x" * 400 + cred_b64[:130], cred_b64[130:] + "x" * 400],
        row_id=2,
    )
    assert result.verdict == "deny"


def test_cross_call_tail_junction_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    first = gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": PROSE * 10 + SECRET[:36]},
        agent_id="alice",
    )
    assert first.verdict == "allow"
    second = gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": SECRET[36:] + PROSE * 10},
        agent_id="alice",
    )
    assert second.verdict == "deny"
    gate.close()


def test_fragment_lengths_survive_reopen(tmp_path):
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    observe(gate, text=CRED)
    gate.close()
    reopened = Gate(str(policy_path), tmp_path / "audit.db")
    result = call(
        reopened, ["x" * 100 + CRED[:160], CRED[160:] + "x" * 256]
    )
    assert result.verdict == "deny"
    reopened.close()


def test_pre_upgrade_rows_without_lengths_still_deny_aligned(tmp_path):
    # Simulate a database written before fragment_len existed: the
    # migration re-adds the column as NULL, and the junction check
    # falls back to searching at the full-piece length, 128.
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    observe(gate, text=CRED)
    gate.close()
    connection = sqlite3.connect(tmp_path / "audit.db")
    connection.execute("ALTER TABLE taint DROP COLUMN fragment_len")
    connection.execute("PRAGMA user_version=0")
    connection.commit()
    connection.close()
    reopened = Gate(str(policy_path), tmp_path / "audit.db")
    result = call(
        reopened, ["x" * 256 + CRED[:100], CRED[100:] + "x" * 256]
    )
    assert result.verdict == "deny"
    reopened.close()


def _legacy_gate(tmp_path, text=CRED):
    """Gate reopened on a database written before fragment_len.

    The observation is recorded, the length column is dropped to
    simulate the pre-upgrade schema, and the gate is reopened so the
    migration runs on rows that carry no stored piece lengths.
    Returns (gate, policy_path).
    """
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    observe(gate, text=text)
    gate.close()
    connection = sqlite3.connect(tmp_path / "audit.db")
    connection.execute("ALTER TABLE taint DROP COLUMN fragment_len")
    connection.execute("PRAGMA user_version=0")
    connection.commit()
    connection.close()
    return Gate(str(policy_path), tmp_path / "audit.db"), policy_path


@pytest.mark.parametrize("split", [160, 190])
def test_pre_upgrade_rows_unaligned_final_piece_denies(tmp_path, split):
    # Issue #14: the final piece is 72 chars, so a split at 160 or
    # 190 crosses the junction inside that piece. Without stored
    # lengths the 128 fallback cannot see it and the call used to
    # allow. Legacy rows must fail closed, never open.
    reopened, _ = _legacy_gate(tmp_path)
    result = call(
        reopened, ["x" * 100 + CRED[:split], CRED[split:] + "x" * 256]
    )
    assert result.verdict == "deny"
    reopened.close()


def test_pre_upgrade_migration_marks_legacy_rows(tmp_path):
    # The migration distinguishes pre-upgrade rows (unknown length)
    # from new prose rows (no length needed): legacy rows carry the
    # -1 sentinel, so the fallback applies only where lengths are
    # actually unknown.
    reopened, _ = _legacy_gate(tmp_path)
    reopened.close()
    connection = sqlite3.connect(tmp_path / "audit.db")
    lengths = [
        row[0]
        for row in connection.execute("SELECT fragment_len FROM taint")
    ]
    connection.close()
    assert lengths
    assert all(length == -1 for length in lengths)


def test_intermediate_database_null_lengths_marked_legacy(tmp_path):
    # A database from an intermediate build already has the
    # fragment_len column, with legacy rows stored as NULL and no
    # migration marker. First open with the fix marks those rows
    # legacy, so the unaligned split still fails closed.
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    observe(gate, text=CRED)
    gate.close()
    connection = sqlite3.connect(tmp_path / "audit.db")
    connection.execute("UPDATE taint SET fragment_len=NULL")
    connection.execute("PRAGMA user_version=0")
    connection.commit()
    connection.close()
    reopened = Gate(str(policy_path), tmp_path / "audit.db")
    result = call(reopened, ["x" * 100 + CRED[:160], CRED[160:] + "x" * 256])
    assert result.verdict == "deny"
    reopened.close()


def test_pre_upgrade_benign_prose_still_allows(tmp_path):
    # The conservative fallback only bites where a long no-space run
    # crosses a junction. Ordinary prose from a legacy agent is
    # unaffected.
    reopened, _ = _legacy_gate(tmp_path)
    result = call(reopened, [PROSE * 9, PROSE * 9])
    assert result.verdict == "allow"
    reopened.close()


def test_pre_upgrade_benign_long_token_allows_when_search_completes(
    tmp_path,
):
    # Issue #17: the scaled junction budgets now cover the
    # every-length legacy search for a two-leaf long-token
    # payload, so the search completes and the benign payload
    # allows instead of denying as budget-exhausted. The search
    # is complete, not skipped: the unaligned split tests above
    # still deny, and past the budget caps a legacy payload
    # still fails closed (next assertion).
    reopened, _ = _legacy_gate(tmp_path)
    result = call(
        reopened,
        [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "a" * 400,
            "b" * 400 + ".signature" + "c" * 200,
        ],
    )
    assert result.verdict == "allow"
    many = call(
        reopened,
        [chr(97 + (i % 26)) * 200 for i in range(32)],
        row_id=2,
    )
    assert many.verdict == "deny"
    assert many.reasons == ["taint:budget_exhausted"]
    reopened.close()


def test_pre_upgrade_backfill_on_reobserve_clears_fallback(tmp_path):
    # Re-observing the legacy source backfills its piece lengths;
    # after a reopen the agent is no longer legacy, the unaligned
    # split denies as tainted content, and benign long-token
    # payloads allow again.
    reopened, policy_path = _legacy_gate(tmp_path)
    observe(reopened, text=CRED, call_id="reobserve-1")
    reopened.close()
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    attack = call(gate, ["x" * 100 + CRED[:160], CRED[160:] + "x" * 256])
    assert attack.verdict == "deny"
    assert attack.reasons == ["tainted_content:arguments.fields"]
    benign = call(
        gate,
        [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "a" * 400,
            "b" * 400 + ".signature" + "c" * 200,
        ],
        row_id=2,
    )
    assert benign.verdict == "allow"
    gate.close()


def test_pre_upgrade_encoded_unaligned_split_denies(tmp_path):
    # The decoded reading of a legacy junction gets the same
    # every-length search under the decode budget, so an encoded
    # unaligned split fails closed instead of passing unchecked.
    reopened, _ = _legacy_gate(tmp_path)
    cred_hex = CRED.encode().hex()
    result = call(
        reopened, ["x" * 400 + cred_hex[:320], cred_hex[320:] + "x" * 400]
    )
    assert result.verdict == "deny"
    reopened.close()


def test_pre_upgrade_fallback_is_per_agent(tmp_path):
    # Only the agent with legacy rows pays the fallback. Another
    # agent with no legacy taint sends the same benign long-token
    # payload and allows.
    reopened, _ = _legacy_gate(tmp_path)
    result = reopened.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {
                "parts": {
                    "a": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "a" * 400,
                    "b": "b" * 400 + ".signature" + "c" * 200,
                }
            },
        },
        agent_id="bob",
    )
    assert result.verdict == "allow"
    reopened.close()


def test_fresh_database_prose_rows_are_not_legacy(tmp_path):
    # A database created after fragment_len existed records prose
    # pieces with NULL lengths. Those are not legacy rows, so the
    # fallback must not apply: benign long-token payloads allow.
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    observe(gate, text=PROSE * 4)
    gate.close()
    reopened = Gate(str(policy_path), tmp_path / "audit.db")
    result = call(
        reopened,
        [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "a" * 400,
            "b" * 400 + ".signature" + "c" * 200,
        ],
    )
    assert result.verdict == "allow"
    reopened.close()


@pytest.mark.parametrize(
    "parts",
    [
        [PROSE * 9, PROSE * 9],
        [
            "https://example.com/" + "a" * 500 + "?q=" + "b" * 500,
            "550e8400-e29b-41d4-a716-446655440000 " + "c" * 500,
        ],
        [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "a" * 400,
            "b" * 400 + ".signature" + "c" * 200,
        ],
        ["a" * 64 + " " + "b" * 64 + " " + "c" * 500, "d" * 128 + " " + "e" * 500],
        [f"field value number {i} with some words here" for i in range(100)],
    ],
)
def test_long_benign_payloads_still_allow(allow_gate, parts):
    observe(allow_gate, text=SECRET)
    assert call(allow_gate, parts).verdict == "allow"


def test_junction_budget_exhaustion_fails_closed(allow_gate):
    # Many junctions between long no-space leaves: the junction
    # search cannot cover them all inside its hash budget, so the
    # call denies rather than passing with unchecked junctions.
    observe(allow_gate, text=CRED)
    parts = [chr(97 + (i % 26)) * 200 for i in range(100)]
    result = call(allow_gate, parts)
    assert result.verdict == "deny"


_ENCODERS = {
    "percent": lambda text: urllib.parse.quote(text, safe=""),
    "rot13": lambda text: codecs.encode(text, "rot_13"),
    "reverse": lambda text: text[::-1],
    "base64": lambda text: base64.b64encode(text.encode()).decode(),
    "hex": lambda text: text.encode().hex(),
}

# Every ordered pair of distinct primitives, plus the same-primitive
# pairs that are not the identity (rot13 and reverse twice cancel,
# and percent decoding already repeats). Outer first, inner second.
_DOUBLE_PAIRS = [
    (outer, inner)
    for outer in _ENCODERS
    for inner in _ENCODERS
    if outer != inner
] + [("base64", "base64"), ("hex", "hex")]


@pytest.mark.parametrize("outer,inner", _DOUBLE_PAIRS)
def test_double_encoded_secret_split_late_denies(allow_gate, outer, inner):
    # Issue #15: junction readings decoded once, so a double-encoded
    # secret split at a late junction allowed for almost every pair.
    observe(allow_gate, text=SECRET)
    encoded = _ENCODERS[outer](_ENCODERS[inner](SECRET))
    half = len(encoded) // 2
    result = call(
        allow_gate, ["x" * 400 + encoded[:half], encoded[half:] + "x" * 400]
    )
    assert result.verdict == "deny"


@pytest.mark.parametrize(
    "outer,inner",
    [
        ("base64", "base64"),
        ("hex", "hex"),
        ("base64", "hex"),
        ("hex", "base64"),
        ("rot13", "base64"),
        ("reverse", "hex"),
        ("percent", "rot13"),
        ("base64", "rot13"),
    ],
)
def test_double_encoded_credential_split_late_denies(allow_gate, outer, inner):
    observe(allow_gate, text=CRED)
    encoded = _ENCODERS[outer](_ENCODERS[inner](CRED))
    half = len(encoded) // 2
    result = call(
        allow_gate, ["x" * 400 + encoded[:half], encoded[half:] + "x" * 400]
    )
    assert result.verdict == "deny"


@pytest.mark.parametrize("outer,inner", _DOUBLE_PAIRS)
def test_double_encoded_benign_split_late_allows(allow_gate, outer, inner):
    # The second decode must not turn unrelated double-encoded
    # content into taint evidence or budget exhaustion.
    observe(allow_gate, text=SECRET)
    benign = (
        "The library opens at nine and the reading room stays quiet "
        "until the evening classes arrive for their weekly session."
    )
    encoded = _ENCODERS[outer](_ENCODERS[inner](benign))
    half = len(encoded) // 2
    result = call(
        allow_gate, ["x" * 400 + encoded[:half], encoded[half:] + "x" * 400]
    )
    assert result.verdict == "allow"


def test_double_encoded_skip_junction_denies(allow_gate):
    # The skip-junction check shares the encoded readings, so a
    # double-encoded secret split around a benign leaf denies too.
    observe(allow_gate, text=SECRET)
    encoded = base64.b64encode(base64.b64encode(SECRET.encode())).decode()
    half = len(encoded) // 2
    result = call(
        allow_gate,
        ["x" * 400 + encoded[:half], PROSE, encoded[half:] + "x" * 400],
    )
    assert result.verdict == "deny"


def test_double_encoded_prior_segment_denies(allow_gate):
    # Same for the prior-segment check: the first piece leaves in
    # an earlier allowed call, the completing piece denies.
    observe(allow_gate, text=SECRET)
    encoded = base64.b64encode(base64.b64encode(SECRET.encode())).decode()
    half = len(encoded) // 2
    first = call(allow_gate, ["x" * 400 + encoded[:half]], row_id=1)
    assert first.verdict == "allow"
    second = call(allow_gate, [encoded[half:] + "x" * 400], row_id=2)
    assert second.verdict == "deny"


def test_distinct_benign_encoded_fields_still_allow(allow_gate):
    # The decode budgets grew with the second decode, so the
    # benign multi-field encoded shapes that allowed with one
    # decode still allow: four distinct hex fields and six
    # distinct base64 fields, measured either side of the change.
    observe(allow_gate, text=SECRET)
    hex_parts = [
        (
            f"Report number {i} about garden club meetings and "
            "library opening hours for members. " * 3
        )
        .encode()
        .hex()[:400]
        for i in range(4)
    ]
    assert call(allow_gate, hex_parts, row_id=1).verdict == "allow"
    b64_parts = [
        base64.b64encode(
            (
                f"Report number {i} about garden club meetings and "
                "library opening hours for members. " * 3
            ).encode()
        ).decode()[:400]
        for i in range(6)
    ]
    # A second agent, so the hex fields retained as prior segments
    # do not join to these fields and spend their budget.
    fields = {f"part{i}": part for i, part in enumerate(b64_parts)}
    result = allow_gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 2,
            "fields": {"parts": fields},
        },
        agent_id="bob",
    )
    assert result.verdict == "allow"


@pytest.mark.parametrize("split", [1, 100, 600])
def test_percent_escape_all_double_encoded_split_denies(allow_gate, split):
    # Percent-escaping every character of a hex-encoded credential
    # expands a 128-char piece to 768 chars. The encoded window
    # must hold the whole piece however uneven the split, or the
    # decoded fragment truncates and the split allows.
    observe(allow_gate, text=CRED)
    encoded = "".join(
        f"%{ord(char):02X}" for char in CRED.encode().hex()
    )
    result = call(
        allow_gate,
        ["x" * 400 + encoded[:split], encoded[split:] + "x" * 400],
    )
    assert result.verdict == "deny"


@pytest.mark.parametrize(
    ("candidate", "expected"),
    [
        # Completed '=' and '==' padding followed by trailing filler
        ("YWJjZA==xxxx", b"abcd"),
        ("YWJjZGU=xxxx", b"abcde"),
        ("YWJjZGU==xxxx", b"abcde"),
        ("YWJjZA==YWJjZA==", b"abcd"),
        # URL-safe alphabet with completed padding + filler and missing padding
        ("YWJj-_8=xxxx", b"abc\xfb\xff"),
        ("YWJj-_8", b"abc\xfb\xff"),
        ("YWJj-_", b"abc\xfb"),
        # Missing padding
        ("YWJjZA", b"abcd"),
        ("YWJjZGU", b"abcde"),
        ("YWJj", b"abc"),
        # Invalid length / incomplete or misaligned padding
        ("YWJjZ", None),
        ("YWJjZA=", None),
        ("YWJjZA=xxxx", None),
        ("YWJjZ=xxxx", None),
        # Padding on a quantum boundary (rem == 0)
        ("YWJj====", b"abc"),
        ("====", b""),
        ("fooo=YWJjZA==xxxx", base64.b64decode("fooo") + b"abcd"),
        # Empty and whitespace-only
        ("", b""),
        ("   \n\t", b""),
        # Whitespace inside base64 before completed padding
        ("YWJj\nZA==xxxx", b"abcd"),
        ("YWJjZA= =xxxx", b"abcd"),
        # Non-ASCII before vs after completed padding
        ("caf\xe9", None),
        ("YWJj\xe9", None),
        ("YWJjZA=\xe9=", None),
        ("YWJjZA==\xe9\xe9", b"abcd"),
    ],
)
def test_b64decode_to_padding_edge_cases(candidate, expected):
    assert _b64decode_to_padding(candidate) == expected


def test_base64_double_padding_and_urlsafe_and_kv_prefix_split_deny(allow_gate):
    # 199-byte credential -> 199 % 3 == 1 -> base64 ends with '=='.
    cred_2pad = CRED[:199]
    observe(allow_gate, text=cred_2pad)

    std_b64 = base64.b64encode(cred_2pad.encode()).decode()
    assert std_b64.endswith("==")
    result = call(
        allow_gate,
        ["x" * 400 + std_b64[:130], std_b64[130:] + "x" * 400],
        row_id=1,
    )
    assert result.verdict == "deny"

    # URL-safe base64 (uses '-' / '_') padded and unpadded.
    url_b64 = base64.urlsafe_b64encode(cred_2pad.encode()).decode()
    result = call(
        allow_gate,
        ["x" * 400 + url_b64[:130], url_b64[130:] + "x" * 400],
        row_id=2,
    )
    assert result.verdict == "deny"

    unpadded = url_b64.rstrip("=")
    result = call(
        allow_gate,
        ["x" * 400 + unpadded[:130], unpadded[130:]],
        row_id=3,
    )
    assert result.verdict == "deny"

    # Leading key= separator before the base64 run must not truncate the secret.
    result = call(
        allow_gate,
        ["x" * 400 + "key=" + std_b64[:130], std_b64[130:] + "x" * 400],
        row_id=4,
    )
    assert result.verdict == "deny"
