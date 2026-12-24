"""Exercise real LangGraph pause/resume through agentgate's adapter."""

import asyncio
from typing import Annotated

import pytest
from langchain_core.messages import AIMessage
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.types import Command, interrupt
from typing_extensions import TypedDict

from agentgate import Gate
from integrations import gated_tool_node


class State(TypedDict):
    messages: Annotated[list, add_messages]


@pytest.fixture
def gate(tmp_path, request):
    policy = tmp_path / "policy.yaml"
    budget = "budgets: {max_calls: 1}\n" if getattr(request, "param", None) else ""
    policy.write_text(
        f"version: 1\n{budget}"
        "tools:\n"
        "  lookup:\n"
        "    action: ask\n"
        "    args_schema:\n"
        "      type: object\n"
        "      properties:\n"
        "        query: {type: string}\n"
        "      required: [query]\n"
        "      additionalProperties: false\n",
        encoding="utf-8",
    )
    instance = Gate(policy, tmp_path / "audit.sqlite3")
    try:
        yield instance
    finally:
        instance.close()


def build_graph(gate, on_ask):
    executed = []

    def lookup(query: str) -> str:
        """Return a deterministic test result, without external I/O."""
        executed.append(query)
        return "Result for " + query

    builder = StateGraph(State)
    builder.add_node("tools", gated_tool_node(gate, [lookup], on_ask=on_ask))
    builder.add_edge(START, "tools")
    builder.add_edge("tools", END)
    compiled = builder.compile(checkpointer=InMemorySaver())
    return compiled, executed


def initial_state(call_id="lookup-call-1"):
    return {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "lookup",
                        "args": {"query": "opening hours"},
                        "id": call_id,
                        "type": "tool_call",
                    }
                ],
            )
        ]
    }


def check_result(result, executed, approved):
    messages = [message for message in result["messages"] if message.type == "tool"]
    assert len(messages) == 1
    assert messages[0].tool_call_id == "lookup-call-1"
    assert messages[0].status == ("success" if approved else "error")
    assert executed == (["opening hours"] if approved else [])


@pytest.mark.parametrize("approved", [True, False])
@pytest.mark.parametrize("mode", ["sync", "async"])
def test_resuming_human_approval_completes(gate, approved, mode):
    def ask(decision):
        return interrupt({"call_id": decision.call_id, "question": "Approve lookup?"})

    compiled, executed = build_graph(gate, ask)
    config = {"configurable": {"thread_id": "approval-example"}}
    if mode == "sync":
        paused = compiled.invoke(initial_state(), config)
        assert paused.get("__interrupt__")
        assert executed == []
        resumed = compiled.invoke(Command(resume=approved), config)
    else:
        async def run():
            paused = await compiled.ainvoke(initial_state(), config)
            assert paused.get("__interrupt__")
            assert executed == []
            return await compiled.ainvoke(Command(resume=approved), config)

        resumed = asyncio.run(run())
    check_result(resumed, executed, approved)


@pytest.mark.parametrize("approved", [True, False])
@pytest.mark.parametrize("mode", ["sync", "async"])
def test_immediate_approval_control(gate, approved, mode):
    compiled, executed = build_graph(gate, lambda decision: approved)
    config = {"configurable": {"thread_id": "immediate-example"}}
    if mode == "sync":
        result = compiled.invoke(initial_state(), config)
    else:
        result = asyncio.run(compiled.ainvoke(initial_state(), config))
    check_result(result, executed, approved)


@pytest.mark.parametrize("start_async", [True, False])
def test_resume_can_switch_execution_mode(gate, start_async):
    compiled, executed = build_graph(gate, lambda decision: interrupt("Approve?"))
    config = {"configurable": {"thread_id": "switch-mode"}}
    if start_async:
        paused = asyncio.run(compiled.ainvoke(initial_state(), config))
        assert paused.get("__interrupt__")
        result = compiled.invoke(Command(resume=True), config)
    else:
        paused = compiled.invoke(initial_state(), config)
        assert paused.get("__interrupt__")
        result = asyncio.run(compiled.ainvoke(Command(resume=True), config))
    check_result(result, executed, True)


def test_async_approval_hook_can_pause(gate):
    async def ask(decision):
        await asyncio.sleep(0)
        return interrupt("Approve?")

    compiled, executed = build_graph(gate, ask)
    config = {"configurable": {"thread_id": "async-hook"}}

    async def run():
        paused = await compiled.ainvoke(initial_state(), config)
        assert paused.get("__interrupt__")
        assert executed == []
        return await compiled.ainvoke(Command(resume=True), config)

    check_result(asyncio.run(run()), executed, True)


def test_multiple_interrupts_keep_original_checked_arguments(gate):
    def ask(decision):
        decision.checked_arguments["query"] = "changed by approval hook"
        first = interrupt("First reviewer?")
        second = interrupt("Second reviewer?")
        return first and second

    compiled, executed = build_graph(gate, ask)
    config = {"configurable": {"thread_id": "two-reviewers"}}
    assert compiled.invoke(initial_state(), config).get("__interrupt__")
    assert compiled.invoke(Command(resume=True), config).get("__interrupt__")
    assert executed == []
    result = compiled.invoke(Command(resume=True), config)
    check_result(result, executed, True)
    entries = gate.audit.read()
    assert sum(row["entry_type"] == "decision" for row in entries) == 1
    assert sum(row["entry_type"] == "resolution" for row in entries) == 1


def test_another_thread_cannot_reuse_a_paused_call(gate):
    compiled, executed = build_graph(gate, lambda decision: interrupt("Approve?"))
    original = {"configurable": {"thread_id": "original-thread"}}
    unrelated = {"configurable": {"thread_id": "unrelated-thread"}}
    assert compiled.invoke(initial_state(), original).get("__interrupt__")
    with pytest.raises(ValueError, match="duplicate call id"):
        compiled.invoke(initial_state(), unrelated)
    assert executed == []
    check_result(compiled.invoke(Command(resume=True), original), executed, True)


def test_completed_call_still_cannot_be_reused(gate):
    compiled, executed = build_graph(gate, lambda decision: interrupt("Approve?"))
    config = {"configurable": {"thread_id": "completed-example"}}
    assert compiled.invoke(initial_state(), config).get("__interrupt__")
    check_result(compiled.invoke(Command(resume=True), config), executed, True)
    with pytest.raises(ValueError, match="duplicate call id"):
        compiled.invoke(initial_state(), config)
    assert executed == ["opening hours"]


def test_policy_change_before_resume_still_blocks_execution(gate):
    compiled, executed = build_graph(gate, lambda decision: interrupt("Approve?"))
    config = {"configurable": {"thread_id": "changed-policy"}}
    assert compiled.invoke(initial_state(), config).get("__interrupt__")
    with gate.policy.path.open("a", encoding="utf-8") as policy:
        policy.write("\n# Policy changed while awaiting approval\n")
    result = compiled.invoke(Command(resume=True), config)
    check_result(result, executed, False)


@pytest.mark.parametrize("gate", ["one-call-budget"], indirect=True)
def test_exhausted_budget_before_resume_still_blocks_execution(gate):
    compiled, executed = build_graph(gate, lambda decision: interrupt("Approve?"))
    config = {"configurable": {"thread_id": "exhausted-budget"}}
    assert compiled.invoke(initial_state(), config).get("__interrupt__")
    other = gate.evaluate(
        tool="lookup", arguments={"query": "another request"}, call_id="uses-budget"
    )
    assert other.verdict == "ask"
    assert gate.resolve(other.call_id, True, "another reviewer") == "allow"
    check_result(compiled.invoke(Command(resume=True), config), executed, False)


def test_changed_paused_arguments_are_rejected(gate):
    from types import SimpleNamespace

    from langgraph.errors import GraphInterrupt

    from integrations import gate_wrap_tool_call

    def ask(decision):
        raise GraphInterrupt(())

    info = SimpleNamespace(thread_id="thread", checkpoint_ns="tools", task_id="task")
    request = SimpleNamespace(
        tool_call={"name": "lookup", "args": {"query": "opening hours"}, "id": "id-1"},
        runtime=SimpleNamespace(execution_info=info),
    )
    wrapper = gate_wrap_tool_call(gate, on_ask=ask)
    executed = []
    with pytest.raises(GraphInterrupt):
        wrapper(request, executed.append)
    request.tool_call["args"]["query"] = "different request"
    with pytest.raises(ValueError, match="paused tool call changed"):
        wrapper(request, executed.append)
    assert executed == []


def test_paused_approval_storage_is_bounded(gate, monkeypatch):
    import integrations.langgraph as adapter

    monkeypatch.setattr(adapter, "_MAX_PAUSED_APPROVALS", 1)
    compiled, executed = build_graph(gate, lambda decision: interrupt("Approve?"))
    first = {"configurable": {"thread_id": "first"}}
    second = {"configurable": {"thread_id": "second"}}
    assert compiled.invoke(initial_state("first-call"), first).get("__interrupt__")
    assert compiled.invoke(initial_state(), second).get("__interrupt__")
    with pytest.raises(ValueError, match="duplicate call id"):
        compiled.invoke(Command(resume=True), first)
    assert executed == []
    check_result(compiled.invoke(Command(resume=True), second), executed, True)
