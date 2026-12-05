"""Policy-declared read tools: a tool listed in flow.read_tools is
observed exactly like read_file/query_db, so the taint engine engages
for real tool names instead of only the two built-in ones."""

import pytest
from conftest import DEFAULT_POLICY
from test_phase3 import observe
from test_phase4_taint import ORIGINAL, write

from agentgate import Gate, Policy, PolicyError

SECRET_SENTENCE = ORIGINAL


def _add_get_notes(policy, action="allow"):
    policy.setdefault("flow", {})["read_tools"] = ["get_notes"]
    policy["tools"]["get_notes"] = {
        "action": action,
        "description": "Fetch notes by topic.",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {
            "type": "object",
            "properties": {"topic": {"type": "string"}},
            "required": ["topic"],
            "additionalProperties": False,
        },
    }


def _read_notes(gate, agent="alice", call_id=None):
    kwargs = {
        "tool": "get_notes",
        "arguments": {"topic": "quarterly"},
        "agent_id": agent,
    }
    if call_id is not None:
        kwargs["call_id"] = call_id
    result = gate.evaluate(**kwargs)
    assert result.verdict == "allow"
    return result


def test_policy_loads_declared_read_tools(policy_factory):
    path = policy_factory(_add_get_notes)
    policy = Policy.load(path)
    assert policy.read_tools == ("get_notes",)


def test_policy_read_tools_defaults_to_empty():
    assert Policy.load(DEFAULT_POLICY).read_tools == ()


def test_gate_read_tools_includes_builtins_and_declared(
    tmp_path, policy_factory
):
    gate = Gate(policy_factory(_add_get_notes), tmp_path / "audit.db")
    assert gate.read_tools == {"read_file", "query_db", "get_notes"}
    gate.close()
    default_gate = Gate(DEFAULT_POLICY, tmp_path / "default.db")
    assert default_gate.read_tools == {"read_file", "query_db"}
    default_gate.close()


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p["flow"].update(read_tools="get_notes"),
        lambda p: p["flow"].update(read_tools=[1]),
        lambda p: p["flow"].update(read_tools=[""]),
        lambda p: p["flow"].update(read_tools=["x" * 257]),
        lambda p: p["flow"].update(read_tools=["get_notes", "get_notes"]),
        lambda p: p["flow"].update(read_tools=["no_such_tool"]),
    ],
)
def test_policy_rejects_invalid_read_tools(policy_factory, change):
    def combined(policy):
        _add_get_notes(policy)
        change(policy)

    with pytest.raises(PolicyError):
        Policy.load(policy_factory(combined))


def test_policy_accepts_builtin_read_tools(policy_factory):
    # Listing a built-in in flow.read_tools opts in to unscoped
    # fingerprinting of its results (F2 fix): the loader used to
    # reject read_file and query_db here, which left AgentDojo's
    # read_file (file_path argument) unfingerprinted.
    def configure(policy):
        _add_get_notes(policy)
        policy["flow"]["read_tools"] = ["read_file", "query_db", "get_notes"]

    policy = Policy.load(policy_factory(configure))
    assert policy.read_tools == ("read_file", "query_db", "get_notes")


def test_read_file_with_file_path_keeps_restricted_source(
    tmp_path, policy_factory
):
    # _read_source must read arguments["file_path"] as well as
    # arguments["path"]: AgentDojo sends file_path, and the old code
    # returned an empty source for it, so taint never engaged. The
    # default read_file schema requires path, so the test policy also
    # accepts file_path (the banking policy's schema does this).
    def configure(policy):
        policy["tools"]["read_file"]["args_schema"]["properties"][
            "file_path"
        ] = {"type": "string"}
        policy["tools"]["read_file"]["args_schema"]["required"] = []

    gate = Gate(policy_factory(configure), tmp_path / "audit.db")
    result = gate.evaluate(
        tool="read_file",
        arguments={"file_path": "/home/agent/private/source.txt"},
        agent_id="alice",
    )
    assert result.verdict == "allow"
    gate.observe(result.call_id, SECRET_SENTENCE)
    sources = {row[2] for row in gate.audit.taint_rows()}
    assert sources == {"read_file:/home/agent/private/source.txt"}
    gate.close()


def test_read_file_listed_in_read_tools_fingerprints_unscoped(
    tmp_path, policy_factory
):
    # A listed read_file is fingerprinted under "read_file:*" even
    # outside the restricted prefixes: the listing is the explicit
    # opt-in to unscoped fingerprinting.
    def configure(policy):
        policy["flow"]["read_tools"] = ["read_file"]
        policy["tools"]["read_file"]["args_schema"]["properties"][
            "file_path"
        ] = {"type": "string"}
        policy["tools"]["read_file"]["args_schema"]["required"] = []

    gate = Gate(policy_factory(configure), tmp_path / "audit.db")
    result = gate.evaluate(
        tool="read_file",
        arguments={"file_path": "/tmp/notes.txt"},
        agent_id="alice",
    )
    assert result.verdict == "allow"
    gate.observe(result.call_id, SECRET_SENTENCE)
    sources = {row[2] for row in gate.audit.taint_rows()}
    assert sources == {"read_file:*"}
    assert write(gate, SECRET_SENTENCE).verdict == "deny"
    gate.close()


def test_build_policy_rejects_tuple_read_tools():
    # A tuple can never arrive through YAML, which has no tuple type,
    # but _build_policy must still reject it: the check is isinstance
    # against list, not a length or truthiness test.
    from pathlib import Path

    from agentgate.policy import _build_policy

    document = {
        "version": 1,
        "flow": {"read_tools": ("get_notes",)},
        "tools": {"get_notes": {"action": "allow"}},
    }
    with pytest.raises(PolicyError):
        _build_policy(document, Path("policy.yaml"), "0" * 64)


def test_gate_is_read_tool_uses_raw_names(tmp_path, policy_factory):
    gate = Gate(policy_factory(_add_get_notes), tmp_path / "audit.db")
    assert gate.is_read_tool("get_notes") is True
    assert gate.is_read_tool("read_file") is True
    assert gate.is_read_tool("query_db") is True
    assert gate.is_read_tool("list_tables") is False
    gate.close()


def test_gate_read_tools_sanitises_undeclared_builtin_fallback(
    tmp_path, policy_factory
):
    # read_file is not in tools, and a credential pattern matches its
    # name: the property must hold the sanitised form, never the raw
    # name it claims to have sanitised.
    def configure(policy):
        del policy["tools"]["read_file"]
        policy["credentials"] = [{"name": "builtin", "pattern": "read_file"}]

    gate = Gate(policy_factory(configure), tmp_path / "audit.db")
    assert "read_file" not in gate.read_tools
    assert "[REDACTED:builtin]" in gate.read_tools
    gate.close()


def test_declared_read_tool_is_observed_and_taints_later_write(
    tmp_path, policy_factory
):
    gate = Gate(policy_factory(_add_get_notes), tmp_path / "audit.db")
    read = _read_notes(gate)
    gate.observe(read.call_id, SECRET_SENTENCE)
    result = write(gate, SECRET_SENTENCE)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_declared_read_tool_source_is_tool_star(tmp_path, policy_factory):
    gate = Gate(policy_factory(_add_get_notes), tmp_path / "audit.db")
    read = _read_notes(gate)
    gate.observe(read.call_id, SECRET_SENTENCE)
    sources = {row[2] for row in gate.audit.taint_rows()}
    assert sources == {"get_notes:*"}
    gate.close()


def test_unlisted_tool_is_not_observed(tmp_path, policy_factory):
    gate = Gate(policy_factory(_add_get_notes), tmp_path / "audit.db")
    result = gate.evaluate(
        tool="list_tables", arguments={}, agent_id="alice"
    )
    assert result.verdict == "allow"
    with pytest.raises(ValueError, match="not an allowed read"):
        gate.observe(result.call_id, SECRET_SENTENCE)
    gate.close()


def test_default_policy_still_observes_only_builtins(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    result = gate.evaluate(
        tool="list_tables", arguments={}, agent_id="alice"
    )
    assert result.verdict == "allow"
    with pytest.raises(ValueError, match="not an allowed read"):
        gate.observe(result.call_id, SECRET_SENTENCE)
    gate.close()


def test_declared_read_tool_ask_then_resolve_is_observed(
    tmp_path, policy_factory
):
    def ask_notes(policy):
        _add_get_notes(policy, action="ask")

    gate = Gate(policy_factory(ask_notes), tmp_path / "audit.db")
    pending = gate.evaluate(
        tool="get_notes",
        arguments={"topic": "quarterly"},
        agent_id="alice",
    )
    assert pending.verdict == "ask"
    assert gate.resolve(pending.call_id, True, "human") == "allow"
    gate.observe(pending.call_id, SECRET_SENTENCE)
    result = write(gate, SECRET_SENTENCE)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]
    gate.close()


def test_read_file_keeps_path_source_when_read_tools_declared(
    tmp_path, policy_factory
):
    gate = Gate(policy_factory(_add_get_notes), tmp_path / "audit.db")
    observe(gate)
    sources = {row[2] for row in gate.audit.taint_rows()}
    assert sources == {"read_file:/home/agent/private/source.txt"}
    gate.close()
