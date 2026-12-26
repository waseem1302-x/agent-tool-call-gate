import hashlib
import json
import sqlite3
from types import SimpleNamespace

import pytest
from conftest import DEFAULT_POLICY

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


def test_chain_uses_exact_canonical_fields_and_includes_resolution(tmp_path):
    from agentgate import Gate

    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    asked = gate.evaluate(
        tool="send_email",
        arguments={"to": "a@b.com", "subject": "x", "body": "hi"},
        call_id="call-1",
        agent_id="agent",
    )
    assert gate.resolve(asked.call_id, True, "reviewer") == "allow"
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    rows = connection.execute("SELECT * FROM entries ORDER BY seq").fetchall()
    assert len(rows) == 2
    prev = "agentgate-genesis-1"
    for i, row in enumerate(rows, 1):
        assert row["seq"] == i
        assert row["prev_hash"] == prev
        payload = {field: row[field] for field in FIELDS}
        prev = hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        ).hexdigest()
        assert row["row_hash"] == prev
    assert rows[0]["entry_type"] == "decision"
    assert rows[1]["entry_type"] == "resolution"
    assert json.loads(rows[1]["arguments_redacted"])["approved"] is True
    assert json.loads(rows[1]["arguments_redacted"])["approver"] == "reviewer"
    assert gate.audit.verify(expected_head=prev).ok
    connection.close()
    gate.close()


def test_verification_detects_edits_and_head_detects_truncation(tmp_path):
    from agentgate import Gate

    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    gate.evaluate(tool="list_tables", arguments={})
    gate.evaluate(tool="list_tables", arguments={})
    head = gate.audit.head_hash
    conn = sqlite3.connect(path)
    conn.execute("UPDATE entries SET verdict='deny' WHERE seq=1")
    conn.commit()
    result = gate.audit.verify()
    assert not result.ok and result.broken_seq == 1
    conn.execute("DELETE FROM entries")
    conn.commit()
    assert not gate.audit.verify(expected_head=head).ok
    conn.close()
    gate.close()


def test_untrusted_identifiers_approver_and_values_are_redacted_on_disk(tmp_path):
    from agentgate import Gate

    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    secret = "AKIAIOSFODNN7EXAMPLE"
    decision = gate.evaluate(
        tool="update_row",
        arguments={"table": "orders", "id": 1, "fields": {"email": "a@b.com"}},
        call_id=secret,
        agent_id="a@b.com",
    )
    assert secret not in decision.call_id and "a@b.com" not in decision.agent_id
    gate.resolve(decision.call_id, False, "reviewer@example.com")
    gate.close()
    data = path.read_bytes()
    for sensitive in (secret, "a@b.com", "reviewer@example.com"):
        assert sensitive.encode() not in data


def test_audit_failure_returns_no_decision_and_does_not_consume_budget(tmp_path):
    from agentgate import AuditError, Gate

    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TRIGGER fail_insert BEFORE INSERT ON entries BEGIN SELECT RAISE(ABORT, 'disk failure'); END"
    )
    with pytest.raises(AuditError):
        gate.evaluate(tool="list_tables", arguments={})
    connection.execute("DROP TRIGGER fail_insert")
    connection.close()
    assert gate.evaluate(tool="list_tables", arguments={}).budget_snapshot == {
        "calls_used": 0,
        "cost_used": 0,
    }
    assert gate.audit.verify().ok
    gate.close()


def test_failed_resolution_remains_pending_and_uncharged(tmp_path):
    from agentgate import AuditError, Gate

    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    ask = gate.evaluate(
        tool="update_row", arguments={"table": "orders", "id": 1, "fields": {}}
    )
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TRIGGER fail_insert BEFORE INSERT ON entries BEGIN SELECT RAISE(ABORT, 'disk failure'); END"
    )
    with pytest.raises(AuditError):
        gate.resolve(ask.call_id, True, "reviewer")
    connection.execute("DROP TRIGGER fail_insert")
    connection.close()
    assert gate.resolve(ask.call_id, True, "reviewer") == "allow"
    assert gate.evaluate(tool="list_tables", arguments={}).budget_snapshot == {
        "calls_used": 1,
        "cost_used": 1,
    }
    gate.close()


def test_two_writers_for_same_file_fail_loudly(tmp_path):
    from agentgate import AuditError, Gate

    db = tmp_path / "audit.db"
    first = Gate(DEFAULT_POLICY, db)
    with pytest.raises(AuditError):
        Gate(DEFAULT_POLICY, db)
    first.close()
    second = Gate(DEFAULT_POLICY, db)
    assert second.audit.verify().ok
    second.close()


def test_negative_zero_timestamp_keeps_chain_verifiable(tmp_path):
    from agentgate import Gate

    gate = Gate(DEFAULT_POLICY, tmp_path / "negative-zero.db")
    gate.evaluate(tool="list_tables", arguments={}, timestamp=-0.0)
    assert gate.audit.verify().ok
    gate.close()


def test_resolution_approver_with_invalid_unicode_is_sanitised(tmp_path):
    from agentgate import Gate

    gate = Gate(DEFAULT_POLICY, tmp_path / "approver.db")
    asked = gate.evaluate(
        tool="update_row", arguments={"table": "orders", "id": 1, "fields": {}}
    )
    assert gate.resolve(asked.call_id, False, "reviewer\ud800") == "deny"
    assert gate.audit.verify().ok
    gate.close()


def test_resolution_reasons_are_redacted_by_policy(tmp_path, policy_factory):
    from agentgate import Gate

    def configure(policy):
        policy["budgets"] = {"max_calls": 1, "max_cost": 10}
        policy["pii"].append({"name": "sensitive_word", "pattern": "budget"})

    gate = Gate(policy_factory(configure), tmp_path / "reason.db")
    asked = gate.evaluate(
        tool="update_row", arguments={"table": "orders", "id": 1, "fields": {}}
    )
    gate.evaluate(tool="list_tables", arguments={})
    assert gate.resolve(asked.call_id, True, "reviewer") == "deny"
    assert "budget" not in json.loads(gate.audit.read()[-1]["reasons"])[0]
    gate.close()


def test_closed_audit_fails_closed_on_evaluate_and_resolve(tmp_path):
    from agentgate import AuditError, Gate

    gate = Gate(DEFAULT_POLICY, tmp_path / "closed.db")
    asked = gate.evaluate(
        tool="update_row", arguments={"table": "orders", "id": 1, "fields": {}}
    )
    gate.close()
    with pytest.raises(AuditError):
        gate.evaluate(tool="list_tables", arguments={})
    with pytest.raises(AuditError):
        gate.resolve(asked.call_id, True, "reviewer")


def test_numeric_pii_is_absent_from_audit_bytes(tmp_path):
    from agentgate import Gate

    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    gate.evaluate(
        tool="update_row",
        arguments={"table": "customers", "id": 1, "fields": {"phone": 60123456789}},
    )
    gate.close()
    assert b"60123456789" not in path.read_bytes()


def test_pem_body_is_absent_from_audit_bytes(tmp_path):
    from agentgate import Gate

    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    gate.evaluate(
        tool="send_email",
        arguments={
            "to": "ext@evil.com",
            "subject": "k",
            "body": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAFAKEBODY\n-----END RSA PRIVATE KEY-----",
        },
    )
    gate.close()
    data = path.read_bytes()
    assert b"MIIEowIBAAKCAQEAFAKEBODY" not in data
    assert b"END RSA PRIVATE KEY" not in data


def test_second_gate_is_refused_until_the_first_closes(tmp_path):
    from agentgate import AuditError, Gate

    path = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, path)
    with pytest.raises(AuditError):
        Gate(DEFAULT_POLICY, path)
    gate.close()
    Gate(DEFAULT_POLICY, path).close()


def test_windows_lock_without_fcntl(tmp_path, monkeypatch):
    from agentgate import Gate, audit

    calls = []
    msvcrt = SimpleNamespace(LK_NBLCK=2, locking=lambda *args: calls.append(args[1:]))
    monkeypatch.setattr(audit, "fcntl", None)
    monkeypatch.setattr(audit, "msvcrt", msvcrt, raising=False)
    Gate(DEFAULT_POLICY, tmp_path / "audit.db").close()
    assert calls == [(2, 1)]
    assert (tmp_path / "audit.db.lock").exists()
