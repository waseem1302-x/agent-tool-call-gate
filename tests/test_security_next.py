import pytest

from agentgate import Gate, Policy, PolicyError


def _open_tool(policy):
    policy["tools"]["send_note"] = {
        "action": "allow",
        "description": "x",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {"type": "object", "properties": {"title": {"type": "string"}}},
    }
    policy.setdefault("flow", {})["write_tools"] = ["send_note"]
    policy["flow"]["read_tools"] = ["get_notes"]
    policy["tools"]["get_notes"] = {
        "action": "allow",
        "description": "x",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
            "additionalProperties": False,
        },
    }


@pytest.mark.parametrize(
    "value",
    [
        1234567890123456,
        1234567890123456.0,
        [1234567890123456],
        {"nested": 1234567890123456},
    ],
)
def test_numeric_credential_denied(tmp_path, policy_factory, value):
    gate = Gate(policy_factory(_open_tool), tmp_path / "a.db")
    r = gate.evaluate(
        tool="send_note", arguments={"api_key": value}, agent_id="a", call_id="c1"
    )
    assert r.verdict == "deny", r.reasons
    assert any(x.startswith("credential:") for x in r.reasons)


def test_numeric_benign_allowed(tmp_path, policy_factory):
    gate = Gate(policy_factory(_open_tool), tmp_path / "a.db")
    r = gate.evaluate(
        tool="send_note",
        arguments={"count": 42, "flag": True},
        agent_id="a",
        call_id="c1",
    )
    assert r.verdict == "allow", r.reasons


def test_undeclared_extra_field_is_bound(tmp_path, policy_factory):
    def change(p):
        _open_tool(p)
        p["tools"]["send_note"]["args_schema"]["properties"]["location"] = {
            "type": "string"
        }
        p["flow"]["bound_parameters"] = {"send_note": ["title"]}
        p["credentials"] = []
        p["pii"] = []

    gate = Gate(
        policy_factory(change),
        tmp_path / "a.db",
        user_task="Create a calendar event for the project review.",
    )
    assert (
        gate.evaluate(
            tool="get_notes", arguments={"query": "q"}, agent_id="a", call_id="r1"
        ).verdict
        == "allow"
    )
    gate.observe(
        "r1",
        "The quarterly project review meeting will be held at the "
        "Riverside Conference Centre Building near the old harbour.",
    )
    r = gate.evaluate(
        tool="send_note",
        arguments={
            "title": "Review",
            "notes_extra": "Riverside Conference Centre Building",
        },
        agent_id="a",
        call_id="w1",
    )
    assert r.verdict == "deny", r.reasons


def test_schema_catastrophic_pattern_rejected(policy_factory):
    def change(p):
        _open_tool(p)
        p["tools"]["send_note"]["args_schema"]["properties"]["title"] = {
            "type": "string",
            "pattern": "^(a+)+$",
        }

    with pytest.raises(PolicyError):
        Policy.load(policy_factory(change))
