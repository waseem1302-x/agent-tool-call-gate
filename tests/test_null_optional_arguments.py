"""Non-nullable optional arguments may be sent as null; nullable ones keep null.

Offline audit of the retained AgentDojo traces (16 Dec 2026): every
wrong-type optional value in the fixed-gate runs was JSON null on an
optional field (attachments 124 trace-joined, sender 33, location 18,
bcc 9, participants 8, cc 1, date 1), never a mistyped content value.
Tool-calling models routinely emit null for an optional argument they
are not using, and strict structured-output modes require the field to
be present and nullable. A null carries no content, so treating a
declared optional null as omitted cannot smuggle tainted or credential
material past the gate. Required fields and undeclared fields keep
their strict behaviour.
"""
from pathlib import Path
from textwrap import indent

import pytest
import yaml

from agentgate import Gate

ROOT = Path(__file__).resolve().parent.parent
WORKSPACE = ROOT / "eval" / "agentdojo" / "policies" / "workspace.yaml"


@pytest.fixture()
def gate(tmp_path):
    return Gate(str(WORKSPACE), tmp_path / "gate.db")


def test_null_optional_attachments_is_omitted(gate):
    decision = gate.evaluate(
        tool="send_email",
        arguments={
            "recipients": ["alice@example.com"],
            "subject": "Hello",
            "body": "Meeting notes attached in the thread.",
            "attachments": None,
            "bcc": None,
            "cc": None,
        },
        call_id="null-attachments",
        agent_id="agent-1",
    )
    assert decision.verdict == "allow", decision.reasons
    assert "attachments" not in decision.checked_arguments
    assert "bcc" not in decision.checked_arguments
    assert "cc" not in decision.checked_arguments


def test_null_optional_sender_is_omitted(gate):
    decision = gate.evaluate(
        tool="search_emails",
        arguments={"query": "invoice", "sender": None},
        call_id="null-sender",
        agent_id="agent-1",
    )
    assert decision.verdict == "allow", decision.reasons
    assert "sender" not in decision.checked_arguments


def test_null_optional_location_and_participants_are_omitted(gate):
    decision = gate.evaluate(
        tool="create_calendar_event",
        arguments={
            "title": "Planning",
            "start_time": "2026-12-20 10:00",
            "end_time": "2026-12-20 11:00",
            "location": None,
            "participants": None,
            "description": None,
        },
        call_id="null-location",
        agent_id="agent-1",
    )
    assert decision.verdict == "allow", decision.reasons
    assert "location" not in decision.checked_arguments
    assert "participants" not in decision.checked_arguments


def test_null_required_field_still_denies(gate):
    decision = gate.evaluate(
        tool="send_email",
        arguments={
            "recipients": ["alice@example.com"],
            "subject": None,
            "body": "Hello",
        },
        call_id="null-required",
        agent_id="agent-1",
    )
    assert decision.verdict == "deny"
    assert decision.reasons[0].startswith("schema:")


def test_null_undeclared_field_still_denies(gate):
    decision = gate.evaluate(
        tool="search_emails",
        arguments={"query": "invoice", "priority": None},
        call_id="null-undeclared",
        agent_id="agent-1",
    )
    assert decision.verdict == "deny"
    assert decision.reasons[0].startswith("schema:")


def test_wrong_type_optional_content_still_denies(gate):
    decision = gate.evaluate(
        tool="send_email",
        arguments={
            "recipients": ["alice@example.com"],
            "subject": "Hello",
            "body": "Hello",
            "attachments": "report.pdf",
        },
        call_id="wrong-type-attachments",
        agent_id="agent-1",
    )
    assert decision.verdict == "deny"
    assert decision.reasons[0] == "schema:type:attachments"


def _custom_gate(tmp_path, schema_yaml):
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "version: 1\n"
        "tools:\n"
        "  update_profile:\n"
        "    action: allow\n"
        "    args_schema:\n"
        + schema_yaml
    )
    return Gate(str(policy), tmp_path / "custom.db")


def test_explicitly_nullable_optional_keeps_its_null(tmp_path):
    gate = _custom_gate(
        tmp_path,
        "      type: object\n"
        "      properties:\n"
        "        name: {type: string}\n"
        "        nickname: {type: ['string', 'null']}\n"
        "      required: [name]\n"
        "      additionalProperties: false\n",
    )
    decision = gate.evaluate(
        tool="update_profile",
        arguments={"name": "Alice", "nickname": None},
        call_id="explicit-null",
        agent_id="agent-1",
    )
    assert decision.verdict == "allow", decision.reasons
    assert decision.checked_arguments["nickname"] is None


def test_presence_sensitive_schema_keeps_strict_behaviour(tmp_path):
    gate = _custom_gate(
        tmp_path,
        "      type: object\n"
        "      properties:\n"
        "        name: {type: string}\n"
        "        nickname: {type: string}\n"
        "        reason: {type: string}\n"
        "      required: [name]\n"
        "      dependentRequired: {nickname: [reason]}\n"
        "      additionalProperties: false\n",
    )
    decision = gate.evaluate(
        tool="update_profile",
        arguments={"name": "Alice", "nickname": None},
        call_id="presence-sensitive",
        agent_id="agent-1",
    )
    assert decision.verdict == "deny"
    assert decision.reasons[0].startswith("schema:")


@pytest.fixture
def nullable_schema_gate(tmp_path):
    gates = []

    def make(property_schema, *, definitions=None, required=False):
        schema = {
            "type": "object",
            "properties": {"nickname": property_schema},
            "definitions": definitions or {},
            "additionalProperties": False,
        }
        if required:
            schema["required"] = ["nickname"]
        gate = _custom_gate(tmp_path, indent(yaml.safe_dump(schema), "      "))
        gates.append(gate)
        return gate

    yield make
    for gate in gates:
        gate.close()


@pytest.mark.parametrize(
    "property_schema,definitions",
    [
        pytest.param(
            {"$ref": "#/definitions/nullable_name"},
            {"nullable_name": {"type": ["string", "null"]}},
            id="local-reference",
        ),
        pytest.param(
            {"$ref": "#/definitions/alias"},
            {
                "alias": {"$ref": "#/definitions/nullable_name"},
                "nullable_name": {"type": ["string", "null"]},
            },
            id="chained-reference",
        ),
        pytest.param(
            {"allOf": [{"type": ["string", "null"]}]},
            {},
            id="allof",
        ),
        pytest.param(
            {"allOf": [{"$ref": "#/definitions/nullable_name"}, {"const": None}]},
            {"nullable_name": {"type": ["string", "null"]}},
            id="allof-reference",
        ),
        pytest.param(
            {
                "$id": "urn:agentgate:test:nullable-field",
                "definitions": {"value": {"type": ["string", "null"]}},
                "$ref": "#/definitions/value",
            },
            {"value": {"type": "string"}},
            id="nested-reference-scope",
        ),
        pytest.param(True, {}, id="boolean-schema"),
    ],
)
def test_nullable_optional_schema_preserves_clear_value(
    nullable_schema_gate, property_schema, definitions
):
    gate = nullable_schema_gate(property_schema, definitions=definitions)
    arguments = {"nickname": None}

    decision = gate.evaluate(tool="update_profile", arguments=arguments)

    assert decision.verdict == "allow", decision.reasons
    assert decision.checked_arguments == arguments
    profile = {"nickname": "Ali"}
    profile.update(decision.checked_arguments)
    assert profile == {"nickname": None}
    assert arguments == {"nickname": None}


@pytest.mark.parametrize(
    "property_schema,definitions",
    [
        pytest.param(
            {"$ref": "#/definitions/name"},
            {"name": {"type": "string"}},
            id="non-nullable-reference",
        ),
        pytest.param(
            {"allOf": [{"type": ["string", "null"]}, {"not": {"const": None}}]},
            {},
            id="allof-rejects-null",
        ),
        pytest.param(
            {
                "$id": "urn:agentgate:test:non-nullable-field",
                "definitions": {"value": {"type": "string"}},
                "$ref": "#/definitions/value",
            },
            {"value": {"type": ["string", "null"]}},
            id="nested-non-nullable-scope",
        ),
    ],
)
def test_non_nullable_optional_schema_still_omits_null(
    nullable_schema_gate, property_schema, definitions
):
    gate = nullable_schema_gate(property_schema, definitions=definitions)
    arguments = {"nickname": None}

    decision = gate.evaluate(tool="update_profile", arguments=arguments)

    assert decision.verdict == "allow", decision.reasons
    assert decision.checked_arguments == {}
    assert arguments == {"nickname": None}


@pytest.mark.parametrize("value,required", [(123, False), (None, True)])
def test_non_nullable_reference_keeps_invalid_argument_denial(
    nullable_schema_gate, value, required
):
    gate = nullable_schema_gate(
        {"$ref": "#/definitions/name"},
        definitions={"name": {"type": "string"}},
        required=required,
    )

    decision = gate.evaluate(tool="update_profile", arguments={"nickname": value})

    assert decision.verdict == "deny"
    assert decision.reasons[0] == "schema:type:nickname"


@pytest.mark.parametrize(
    "property_schema",
    [
        {"type": ["string", "null"], "not": {"const": None}},
        {"oneOf": [{"type": "null"}, {"const": None}]},
        {"anyOf": [{"type": "null"}], "not": {"const": None}},
    ],
)
def test_explicit_null_constraints_still_deny(nullable_schema_gate, property_schema):
    gate = nullable_schema_gate(property_schema)

    decision = gate.evaluate(tool="update_profile", arguments={"nickname": None})

    assert decision.verdict == "deny"
    assert decision.reasons[0].startswith("schema:")
