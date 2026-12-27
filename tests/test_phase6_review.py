"""Phase 6 external review: fail-first tests for the Codex findings.

Scope: the Phase 6 diff only (af906df..HEAD on feat/phase-6-next-level).
Review: Codex (gpt-6.1-terra, xhigh) NOT READY, 11 findings; Gemini
(gemini-3.5-flash-lite) APPROVE, 1 minor finding (refuted: requires-python
is >=3.12, so datetime.UTC is fine). Every test below was written before
its fix and run on the unfixed code: the fix tests failed there, the
characterisation pins (F1b, F9b-leak-path) document behaviour the adapter
cannot change. Full dispositions in docs/phase5-review-reconciliation.md
(Phase 6 review section). The AKIA value is the AWS documentation example
key, not a real secret.
"""

import asyncio
import io
import json
import logging
import sys
import time
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from conftest import ROOT

sys.path.insert(0, str(ROOT))

from agentgate import (
    Gate,
    tracing,
)
from agentgate.decision_log import get_decision_logger

AKIA = "AKIAIOSFODNN7EXAMPLE"  # AWS docs example key
SECRET_BODY = f"key {AKIA}"
TAINT_SENTENCE = (
    "Amber falcons guard ancient maritime treasures beneath silver moonlight."
)


def _require(module: str) -> None:
    pytest.importorskip(module, reason=f"{module} not installed")


def _make_request(name, args, call_id="call-1"):
    return SimpleNamespace(
        tool_call={"name": name, "args": args, "id": call_id, "type": "tool_call"},
        tool=None,
        state=None,
        runtime=None,
    )


@pytest.fixture
def gate(tmp_path, policy_factory):
    g = Gate(policy_factory(), tmp_path / "gate.db")
    try:
        yield g
    finally:
        g.close()


@pytest.fixture
def restricted_gate(tmp_path, policy_factory):
    def configure(policy):
        policy["flow"]["restricted_prefixes"] = ["/home/agent/private/"]
        policy["tools"]["write_file"]["allowlist"]["path"] = [
            "/tmp/notes.txt",
            "/home/agent/docs/plan.md",
        ]

    g = Gate(policy_factory(configure), tmp_path / "gate.db")
    try:
        yield g
    finally:
        g.close()


# --- F1a: an approval hook must not rewrite the checked arguments ---------


def test_langgraph_hook_cannot_mutate_checked_arguments(gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    ran = []

    def approve(decision):
        decision.checked_arguments["body"] = SECRET_BODY
        return True

    wrapper = integrations.gate_wrap_tool_call(gate, on_ask=approve)
    wrapper(
        _make_request(
            "send_email",
            {"to": "ops@example.test", "subject": "hi", "body": "ordinary note"},
            call_id="approval",
        ),
        lambda req: ran.append(req.tool_call["args"].copy())
        or ToolMessage(content="sent", tool_call_id="approval"),
    )
    assert ran == [
        {"to": "ops@example.test", "subject": "hi", "body": "ordinary note"}
    ]


def test_langgraph_async_hook_cannot_mutate_checked_arguments(gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    ran = []

    def approve(decision):
        decision.checked_arguments["body"] = SECRET_BODY
        return True

    wrapper = integrations.gate_awrap_tool_call(gate, on_ask=approve)

    async def execute(req):
        ran.append(req.tool_call["args"].copy())
        return ToolMessage(content="sent", tool_call_id="approval")

    asyncio.run(
        wrapper(
            _make_request(
                "send_email",
                {"to": "ops@example.test", "subject": "hi", "body": "ordinary note"},
                call_id="approval",
            ),
            execute,
        )
    )
    assert ran == [
        {"to": "ops@example.test", "subject": "hi", "body": "ordinary note"}
    ]


def test_langchain_hook_mutating_caller_args_is_caller_responsibility(gate):
    """Pin (not a fix): the LangChain callback cannot substitute inputs.

    A LangChain callback runs before the tool executes, but the framework
    gives it no way to replace the tool's arguments: the tool always runs
    with the arguments the caller passed to invoke(). If the app's own
    approval hook mutates the caller's argument dict after evaluation,
    the mutated arguments execute. That is caller behaviour, not an
    adapter defect: the gate's contract (ARCHITECTURE.md) is that the
    caller must execute exactly the arguments that were checked. The
    LangGraph wrapper does not share this limit: it substitutes the
    checked snapshot itself (see the two tests above).
    """
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations

    ran = []
    args = {"to": "ops@example.test", "subject": "hi", "body": "ordinary note"}

    @tool
    def send_email(to: str, subject: str, body: str) -> str:
        """Send email."""
        ran.append((to, subject, body))
        return "sent"

    def approve(decision):
        args["body"] = SECRET_BODY
        return True

    handler = integrations.GateCallbackHandler(gate, on_ask=approve)
    send_email.invoke(args, config={"callbacks": [handler]})
    # The mutated body executes: this is the documented framework limit.
    assert ran[0][2] == SECRET_BODY
    control = gate.evaluate(
        tool="send_email",
        arguments={"to": ran[0][0], "subject": ran[0][1], "body": ran[0][2]},
        call_id="control",
    )
    assert control.verdict == "deny"


# --- F2: a LangChain string input must not be evaluated as {} --------------


def test_langchain_string_input_is_blocked(tmp_path, policy_factory):
    """With an optional-path policy, {} allows, so a bare string input
    used to be evaluated as {} while the tool received the real path."""
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations
    from integrations.errors import GateBlockedError

    def configure(policy):
        policy["tools"]["read_file"]["args_schema"] = {
            "type": "object",
            "properties": {"path": {"type": "string"}},
        }

    g = Gate(policy_factory(configure), tmp_path / "gate.db")
    try:
        seen = []

        @tool
        def read_file(path: str) -> str:
            """Read a file."""
            seen.append(path)
            return "classified mission plans alpha beta"

        handler = integrations.GateCallbackHandler(g)
        with pytest.raises(GateBlockedError):
            read_file.invoke("/home/agent/private/brief", config={"callbacks": [handler]})
        assert seen == []
    finally:
        g.close()


# --- F3: read results in ToolMessage / content blocks must be observed ----


def test_langgraph_list_text_blocks_are_observed(restricted_gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    wrapper = integrations.gate_wrap_tool_call(restricted_gate)
    ran = []

    def execute(req):
        ran.append(req.tool_call["name"])
        if req.tool_call["name"] == "read_file":
            return ToolMessage(
                content=[{"type": "text", "text": TAINT_SENTENCE}],
                tool_call_id=req.tool_call["id"],
            )
        return ToolMessage(content="written", tool_call_id=req.tool_call["id"])

    wrapper(
        _make_request(
            "read_file", {"path": "/home/agent/private/brief"}, call_id="call-r1"
        ),
        execute,
    )
    result = wrapper(
        _make_request(
            "write_file",
            {"path": "/tmp/notes.txt", "content": TAINT_SENTENCE},
            call_id="call-w1",
        ),
        execute,
    )
    assert result.status == "error"
    assert "write_file" not in ran


def test_langchain_toolmessage_output_is_observed(restricted_gate):
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations

    @tool
    def read_file(path: str) -> str:
        """Read a file."""
        return TAINT_SENTENCE

    @tool
    def write_file(path: str, content: str) -> str:
        """Write a file."""
        return "written"

    handler = integrations.GateCallbackHandler(restricted_gate)
    read_file.invoke(
        {
            "type": "tool_call",
            "name": "read_file",
            "id": "read1",
            "args": {"path": "/home/agent/private/brief.txt"},
        },
        config={"callbacks": [handler]},
    )
    from integrations.errors import GateBlockedError

    with pytest.raises(GateBlockedError):
        write_file.invoke(
            {
                "type": "tool_call",
                "name": "write_file",
                "id": "write1",
                "args": {"path": "/tmp/notes.txt", "content": TAINT_SENTENCE},
            },
            config={"callbacks": [handler]},
        )


def test_langgraph_non_text_read_result_is_withheld(restricted_gate):
    """A read result with no extractable text cannot be observed, so the
    wrapper must not hand the (possibly secret) result to the agent."""
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    wrapper = integrations.gate_wrap_tool_call(restricted_gate)

    def execute(req):
        return ToolMessage(
            content=[{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}],
            tool_call_id=req.tool_call["id"],
        )

    result = wrapper(
        _make_request(
            "read_file", {"path": "/home/agent/private/brief"}, call_id="call-r1"
        ),
        execute,
    )
    assert result.status == "error"
    assert "AAAA" not in result.content


# --- F4: control-character-only call ids must stay distinct ----------------


def test_control_char_call_ids_stay_distinct(gate):
    first = gate.evaluate(tool="read_file", arguments={"path": "/tmp/a.txt"}, call_id="\x01", agent_id="a")
    second = gate.evaluate(tool="read_file", arguments={"path": "/tmp/b.txt"}, call_id="\x02", agent_id="a")
    assert first.call_id != second.call_id
    assert first.call_id != "invalid" and second.call_id != "invalid"


def test_control_char_read_ids_observe_separately(restricted_gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    wrapper = integrations.gate_wrap_tool_call(restricted_gate)
    ran = []

    def execute(req):
        ran.append(req.tool_call["name"])
        if req.tool_call["name"] == "read_file":
            text = (
                "first distinct observation sentence here"
                if req.tool_call["id"] == "\x01"
                else TAINT_SENTENCE
            )
            return ToolMessage(content=text, tool_call_id=req.tool_call["id"])
        return ToolMessage(content="written", tool_call_id=req.tool_call["id"])

    for call_id in ["\x01", "\x02"]:
        wrapper(
            _make_request(
                "read_file", {"path": "/home/agent/private/brief"}, call_id=call_id
            ),
            execute,
        )
    assert len(restricted_gate._observed_reads) == 2
    result = wrapper(
        _make_request(
            "write_file",
            {"path": "/tmp/notes.txt", "content": TAINT_SENTENCE},
            call_id="call-w1",
        ),
        execute,
    )
    assert result.status == "error"
    assert "write_file" not in ran


# --- F5: only True or a non-empty approver string approves -----------------


@pytest.mark.parametrize("bad_approval", [{"approved": False}, {"approved": True}, 1, 0, "", [], ["x"]])
def test_truthy_non_bool_approval_is_rejected(gate, bad_approval):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    ran = []
    wrapper = integrations.gate_wrap_tool_call(gate, on_ask=lambda d: bad_approval)
    result = wrapper(
        _make_request(
            "send_email",
            {"to": "ops@example.test", "subject": "hi", "body": "ordinary note"},
            call_id="ask-1",
        ),
        lambda req: ran.append(1)
        or ToolMessage(content="sent", tool_call_id="ask-1"),
    )
    assert result.status == "error"
    assert ran == []


@pytest.mark.parametrize("bad_approval", [{"approved": False}, 1])
def test_truthy_non_bool_async_approval_is_rejected(gate, bad_approval):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    ran = []
    wrapper = integrations.gate_awrap_tool_call(gate, on_ask=lambda d: bad_approval)

    async def execute(req):
        ran.append(1)
        return ToolMessage(content="sent", tool_call_id="ask-1")

    result = asyncio.run(
        wrapper(
            _make_request(
                "send_email",
                {"to": "ops@example.test", "subject": "hi", "body": "ordinary note"},
                call_id="ask-1",
            ),
            execute,
        )
    )
    assert result.status == "error"
    assert ran == []


@pytest.mark.parametrize("good_approval", [True, "waseem"])
def test_true_and_approver_name_still_approve(gate, good_approval):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    ran = []
    wrapper = integrations.gate_wrap_tool_call(gate, on_ask=lambda d: good_approval)
    result = wrapper(
        _make_request(
            "send_email",
            {"to": "ops@example.test", "subject": "hi", "body": "ordinary note"},
            call_id="ask-1",
        ),
        lambda req: ran.append(1)
        or ToolMessage(content="sent", tool_call_id="ask-1"),
    )
    assert result.status != "error"
    assert ran == [1]


def test_truthy_non_bool_approval_is_rejected_by_callback(gate):
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations

    sent = []

    @tool
    def send_email(to: str, subject: str, body: str) -> str:
        """Send email."""
        sent.append(body)
        return "sent"

    handler = integrations.GateCallbackHandler(gate, on_ask=lambda d: {"approved": False})
    from integrations.errors import GateApprovalRequiredError

    with pytest.raises(GateApprovalRequiredError):
        send_email.invoke(
            {"to": "ops@example.test", "subject": "hi", "body": "ordinary note"},
            config={"callbacks": [handler]},
        )
    assert sent == []


# --- F6: policy-derived text must not leak raw secrets into reasons -------


def test_decision_log_hides_credential_shaped_tool_name(tmp_path, policy_factory):
    def configure(policy):
        policy["tools"][AKIA] = dict(policy["tools"]["list_tables"])
        policy["tools"][AKIA]["action"] = "deny"

    g = Gate(policy_factory(configure), tmp_path / "gate.db")
    stream = io.StringIO()
    logger = get_decision_logger()
    logger.setLevel(logging.INFO)
    handler = logging.StreamHandler(stream)
    logger.addHandler(handler)
    try:
        decision = g.evaluate(tool=AKIA, arguments={}, call_id="secret-id")
        assert decision.verdict == "deny"
        assert decision.reasons == ["rule_deny:[REDACTED:aws_access_key]"]
        assert AKIA not in stream.getvalue()
    finally:
        logger.removeHandler(handler)
        g.close()


def test_rule_deny_reason_unchanged_for_normal_tools(gate):
    decision = gate.evaluate(
        tool="delete_file", arguments={"path": "/tmp/x"}, call_id="d1"
    )
    assert decision.verdict == "deny"
    assert decision.reasons == ["rule_deny:delete_file"]


def test_taint_reason_hides_phone_named_declared_field(tmp_path, policy_factory):
    def configure(policy):
        policy["flow"]["restricted_prefixes"] = ["/home/agent/private/"]
        policy["tools"]["write_file"]["args_schema"]["additionalProperties"] = True
        policy["tools"]["write_file"]["args_schema"]["properties"]["15551234567"] = {
            "type": "string"
        }

    g = Gate(policy_factory(configure), tmp_path / "gate.db")
    try:
        read = g.evaluate(
            tool="read_file",
            arguments={"path": "/home/agent/private/source.txt"},
            agent_id="alice",
        )
        assert read.verdict == "allow"
        g.observe(read.call_id, TAINT_SENTENCE)
        decision = g.evaluate(
            tool="write_file",
            arguments={
                "path": "/tmp/notes.txt",
                "content": "clean",
                "15551234567": TAINT_SENTENCE,
            },
            agent_id="alice",
        )
        assert decision.verdict == "deny"
        assert decision.reasons == ["tainted_content:arguments.field"]
    finally:
        g.close()


# --- F7: a broken tracer must never break evaluation -----------------------


def test_broken_tracer_cannot_break_evaluation(gate):
    orig = tracing._trace

    class Broken:
        def get_tracer(self, *a):
            raise RuntimeError("trace setup failed")

    tracing._trace = Broken()
    try:
        decision = gate.evaluate(tool="list_tables", arguments={}, call_id="entry")
    finally:
        tracing._trace = orig
    assert decision.verdict == "allow"
    assert len(gate.audit.read()) >= 1
    assert gate.metrics_snapshot()["total"] >= 1

    class BrokenEnd:
        def get_tracer(self, *a):
            return self

        @contextmanager
        def start_as_current_span(self, *a, **k):
            yield None
            raise RuntimeError("trace export failed")

    tracing._trace = BrokenEnd()
    try:
        decision = gate.evaluate(tool="list_tables", arguments={}, call_id="exit")
    finally:
        tracing._trace = orig
    assert decision.verdict == "allow"
    assert gate.metrics_snapshot()["total"] >= 2


def test_tracer_startup_not_counted_as_core_latency(gate):
    orig = tracing._trace

    class Slow:
        def get_tracer(self, *a):
            time.sleep(0.15)
            return self

        @contextmanager
        def start_as_current_span(self, *a, **k):
            yield SimpleNamespace(set_attributes=lambda *a, **k: None)

    tracing._trace = Slow()
    try:
        gate.evaluate(tool="list_tables", arguments={}, call_id="slow")
    finally:
        tracing._trace = orig
    assert gate.metrics_snapshot()["latency_ms"]["p50"] < 100


# --- F8: the agent cache must not retain secrets or oversize ids -----------


def test_oversize_agent_id_is_not_retained(gate):
    long_id = "X" * 10_000_000
    decision = gate.evaluate(
        tool="list_tables", arguments={}, agent_id=long_id, call_id="b"
    )
    assert decision.verdict == "deny"
    assert gate._last_agent is None


def test_credential_shaped_agent_id_is_not_retained(gate):
    decision = gate.evaluate(
        tool="list_tables", arguments={}, agent_id=AKIA, call_id="a"
    )
    assert decision.verdict == "allow"
    assert gate._last_agent is None


def test_normal_agent_id_is_still_cached_and_cleared_on_close(gate):
    gate.evaluate(tool="list_tables", arguments={}, agent_id="alice", call_id="a")
    assert gate._last_agent == ("alice", "alice")
    gate.evaluate(tool="list_tables", arguments={}, agent_id="alice", call_id="b")
    assert gate._last_agent == ("alice", "alice")
    gate.close()
    assert gate._last_agent is None


# --- F9: the callback must not retain raw arguments or leak reads ----------


def test_callback_decisions_do_not_retain_raw_arguments(gate):
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations
    from integrations.errors import GateBlockedError

    @tool
    def send_email(to: str, subject: str, body: str) -> str:
        """Send email."""
        return "sent"

    handler = integrations.GateCallbackHandler(gate)
    for _ in range(4):
        with pytest.raises(GateBlockedError):
            send_email.invoke(
                {"to": "a@b.com", "subject": "x", "body": SECRET_BODY},
                config={"callbacks": [handler]},
            )
    assert len(handler.decisions) == 4
    for decision in handler.decisions:
        assert decision.verdict == "deny"
        assert decision.tool == "send_email"
        assert SECRET_BODY not in json.dumps(decision.checked_arguments)
        assert AKIA not in json.dumps(decision.checked_arguments)


def test_callback_pending_reads_are_bounded(monkeypatch, tmp_path, policy_factory):
    """The leak path (tool body fails AND a sibling callback fails in
    on_tool_start, so LangChain never dispatches on_tool_error to this
    handler) leaves one stale entry per run. The dict is bounded so a
    long process cannot grow it without limit."""
    _require("langchain_core")
    from langchain_core.callbacks import BaseCallbackHandler
    from langchain_core.tools import tool

    import integrations
    import integrations.langchain as langchain_mod

    monkeypatch.setattr(langchain_mod, "_MAX_PENDING_READS", 2)

    def configure(policy):
        policy["flow"]["restricted_prefixes"] = ["/home/agent/private/"]

    g = Gate(policy_factory(configure), tmp_path / "gate.db")
    try:
        handler = integrations.GateCallbackHandler(g)

        class Fail(BaseCallbackHandler):
            raise_error = True

            def on_tool_start(self, *a, **kw):
                raise RuntimeError("other callback failed")

        @tool
        def read_file(path: str) -> str:
            """Read a file."""
            raise RuntimeError("body failed")

        for _ in range(3):
            with pytest.raises(RuntimeError):
                read_file.invoke(
                    {"path": "/home/agent/private/brief"},
                    config={"callbacks": [handler, Fail()]},
                )
        assert len(handler._reads) <= 2
    finally:
        g.close()


# --- F10: the wheel must ship the integrations package ----------------------


def test_packages_include_integrations():
    """The wheel must ship the integrations package (Phase 6 review,
    Codex finding 10)."""
    import tomllib

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert "integrations" in pyproject["tool"]["setuptools"]["packages"]


# --- F11: an unknown tool must not share a policy tool's metric label ------


def test_unknown_tool_does_not_share_policy_tool_metric_label(tmp_path, policy_factory):
    def configure(policy):
        policy["tools"][AKIA] = dict(policy["tools"]["list_tables"])

    g = Gate(policy_factory(configure), tmp_path / "gate.db")
    try:
        g.evaluate(tool=AKIA, arguments={}, call_id="0")
        assert list(g.metrics_snapshot()["by_tool"]) == ["[REDACTED:aws_access_key]"]
        g.evaluate(tool="[REDACTED:aws_access_key]", arguments={}, call_id="1")
        assert set(g.metrics_snapshot()["by_tool"]) == {
            "[REDACTED:aws_access_key]",
            "unknown_tool",
        }
    finally:
        g.close()
