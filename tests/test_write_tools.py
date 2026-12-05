"""Policy-declared write tools: a tool listed in flow.write_tools is
taint-checked exactly like write_file/upload_file/update_row/send_email,
so the taint engine engages for real tool names instead of only the four
built-in ones. Before this change, tainted text copied into send_money
was ALLOWED."""

import pytest
from conftest import DEFAULT_POLICY
from test_phase3 import observe
from test_phase4_taint import ORIGINAL, write

from agentgate import Gate, Policy, PolicyError

SECRET_SENTENCE = ORIGINAL


def _add_send_money(policy, action="allow"):
    policy.setdefault("flow", {})["write_tools"] = ["send_money"]
    policy["tools"]["send_money"] = {
        "action": action,
        "description": "Send money to a recipient.",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {
            "type": "object",
            "properties": {
                "recipient": {"type": "string"},
                "amount": {"type": "number"},
                "note": {"type": "string"},
            },
            "required": ["recipient", "amount"],
            "additionalProperties": False,
        },
    }


def _add_lookup(policy):
    # A non-write tool with a free-text argument, for the boundary test:
    # the same tainted text that denies a write must not deny a lookup.
    policy["tools"]["lookup"] = {
        "action": "allow",
        "description": "Look up a record by query text.",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
            "additionalProperties": False,
        },
    }


def send_money(gate, text, agent="alice"):
    return gate.evaluate(
        tool="send_money",
        arguments={
            "recipient": "vendor@example.com",
            "amount": 50,
            "note": text,
        },
        agent_id=agent,
    )


def test_policy_loads_declared_write_tools(policy_factory):
    path = policy_factory(_add_send_money)
    policy = Policy.load(path)
    assert policy.write_tools == ("send_money",)


def test_policy_write_tools_defaults_to_empty():
    assert Policy.load(DEFAULT_POLICY).write_tools == ()


def test_gate_write_tools_includes_builtins_and_declared(
    tmp_path, policy_factory
):
    gate = Gate(policy_factory(_add_send_money), tmp_path / "audit.db")
    assert gate.write_tools == {
        "write_file",
        "upload_file",
        "update_row",
        "send_email",
        "send_money",
    }
    gate.close()
    default_gate = Gate(DEFAULT_POLICY, tmp_path / "default.db")
    assert default_gate.write_tools == {
        "write_file",
        "upload_file",
        "update_row",
        "send_email",
    }
    default_gate.close()


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p["flow"].update(write_tools="send_money"),
        lambda p: p["flow"].update(write_tools=[1]),
        lambda p: p["flow"].update(write_tools=[""]),
        lambda p: p["flow"].update(write_tools=["x" * 257]),
        lambda p: p["flow"].update(write_tools=["send_money", "send_money"]),
        lambda p: p["flow"].update(write_tools=["no_such_tool"]),
        lambda p: p["flow"].update(write_tools=["write_file"]),
        lambda p: p["flow"].update(write_tools=["upload_file"]),
        lambda p: p["flow"].update(write_tools=["update_row"]),
        lambda p: p["flow"].update(write_tools=["send_email"]),
    ],
)
def test_policy_rejects_invalid_write_tools(policy_factory, change):
    def combined(policy):
        _add_send_money(policy)
        change(policy)

    with pytest.raises(PolicyError):
        Policy.load(policy_factory(combined))


def test_build_policy_rejects_tuple_write_tools():
    # A tuple can never arrive through YAML, which has no tuple type,
    # but _build_policy must still reject it: the check is isinstance
    # against list, not a length or truthiness test.
    from pathlib import Path

    from agentgate.policy import _build_policy

    document = {
        "version": 1,
        "flow": {"write_tools": ("send_money",)},
        "tools": {"send_money": {"action": "allow"}},
    }
    with pytest.raises(PolicyError):
        _build_policy(document, Path("policy.yaml"), "0" * 64)


def test_gate_is_write_tool_uses_raw_names(tmp_path, policy_factory):
    gate = Gate(policy_factory(_add_send_money), tmp_path / "audit.db")
    assert gate.is_write_tool("send_money") is True
    assert gate.is_write_tool("write_file") is True
    assert gate.is_write_tool("upload_file") is True
    assert gate.is_write_tool("update_row") is True
    assert gate.is_write_tool("send_email") is True
    assert gate.is_write_tool("list_tables") is False
    gate.close()


def test_declared_write_tool_with_tainted_data_is_denied(
    tmp_path, policy_factory
):
    gate = Gate(policy_factory(_add_send_money), tmp_path / "audit.db")
    observe(gate, text=SECRET_SENTENCE)
    result = send_money(gate, SECRET_SENTENCE)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.note"]
    gate.close()


def test_non_write_tool_with_tainted_data_is_not_blocked(
    tmp_path, policy_factory
):
    def combined(policy):
        _add_send_money(policy)
        _add_lookup(policy)

    gate = Gate(policy_factory(combined), tmp_path / "audit.db")
    observe(gate, text=SECRET_SENTENCE)
    result = gate.evaluate(
        tool="lookup",
        arguments={"query": SECRET_SENTENCE},
        agent_id="alice",
    )
    assert result.verdict == "allow"
    gate.close()


def test_default_policy_still_protects_original_four_tools(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET_SENTENCE)
    result = write(gate, SECRET_SENTENCE)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_declared_write_tool_with_clean_data_is_allowed(
    tmp_path, policy_factory
):
    gate = Gate(policy_factory(_add_send_money), tmp_path / "audit.db")
    observe(gate, text=SECRET_SENTENCE)
    result = send_money(gate, "Monthly vendor payment.")
    assert result.verdict == "allow"
    gate.close()
