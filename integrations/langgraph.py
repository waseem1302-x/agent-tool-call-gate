"""LangGraph ToolNode wrappers, with no framework imports at module import time."""

from __future__ import annotations

import copy
import importlib
import inspect
import json
from collections import OrderedDict

from . import _extract_text, _gate_lock, _observe, _resolve

_MAX_PAUSED_APPROVALS = 256


def _approval_key(request):
    """Identify one checkpointed tool task, consistently across resume."""
    runtime = getattr(request, "runtime", None)
    info = getattr(runtime, "execution_info", None)
    thread = getattr(info, "thread_id", None)
    namespace = getattr(info, "checkpoint_ns", None)
    task = getattr(info, "task_id", None)
    call_id = request.tool_call.get("id")
    if (
        isinstance(thread, str) and thread
        and isinstance(namespace, str)
        and isinstance(task, str) and task
        and isinstance(call_id, str)
    ):
        return thread, namespace, task, call_id
    return None


class _ApprovalReplay:
    """Retain only interrupted asks, never completed or ordinary duplicate calls."""

    def __init__(self, gate, lock, agent_id):
        self.gate = gate
        self.lock = lock
        self.agent_id = agent_id
        self.paused = OrderedDict()

    def prepare(self, request, tool_name):
        key = _approval_key(request)
        with self.lock:
            saved = self.paused.pop(key, None) if key is not None else None
            if saved is None:
                decision = _evaluate(
                    self.gate, self.lock, request, self.agent_id, tool_name
                )
            else:
                signature, original = saved
                if signature != self._signature(request, tool_name):
                    raise ValueError("paused tool call changed")
                decision = copy.deepcopy(original)
        # Neither the approval hook nor the executor can mutate the saved ask.
        checked = copy.deepcopy(decision.checked_arguments)
        snapshot = None
        if key is not None and decision.verdict == "ask":
            snapshot = (
                key, self._signature(request, tool_name), copy.deepcopy(decision)
            )
        return decision, checked, snapshot

    def _signature(self, request, tool_name):
        # JSON preserves distinctions such as True vs 1 that dict equality loses.
        return tool_name, json.dumps(
            request.tool_call["args"], sort_keys=True, allow_nan=False
        )

    def remember(self, snapshot):
        if snapshot is None:
            return
        key, signature, original = snapshot
        with self.lock:
            self.paused[key] = signature, original
            while len(self.paused) > _MAX_PAUSED_APPROVALS:
                self.paused.popitem(last=False)


def _approved(approval) -> bool:
    """Whether an approval-hook result approves the call.

    The documented contract (docs/INTEGRATIONS.md) is that a hook
    returns ``False``, ``True``, or an approver name. Any other truthy
    value (a dict such as ``{"approved": False}``, the integer 1, a
    non-empty list) must NOT approve: ``bool()`` would accept it and
    execute the call (Phase 6 review, Codex finding 5).
    """
    return approval is True or (isinstance(approval, str) and approval != "")


def _framework():
    try:
        importlib.import_module("langgraph")
    except ImportError as exc:
        raise ImportError("LangGraph integration requires langgraph: pip install langgraph") from exc
    try:
        from langchain_core.messages import ToolMessage
    except ImportError as exc:
        raise ImportError(
            "LangGraph integration requires langchain-core: pip install langchain-core"
        ) from exc
    try:
        from langgraph.prebuilt import ToolNode
    except ImportError as exc:
        raise ImportError("LangGraph integration requires langgraph: pip install langgraph") from exc
    return ToolNode, ToolMessage


def _checked_request(request, checked):
    """Send the gate's checked snapshot to the tool, not the original arguments."""
    call = {**request.tool_call, "args": checked}
    if hasattr(request, "override"):
        return request.override(tool_call=call)
    checked_req = copy.copy(request)
    checked_req.tool_call = call
    return checked_req


def _read_result(gate, lock, result, message_type, decision, tool):
    """Observe a read result, or withhold it when it cannot be observed.

    ``tool`` is the raw tool name from the request: classification uses
    the raw name, never the decision's sanitised name, which can
    collide across distinct tools.

    Returns the result to pass on, or an error message when a read
    result carries no extractable text: the gate cannot fingerprint
    it, so handing it to the agent would silently drop the taint a
    later write depends on (Phase 6 review, Codex finding 3). A
    non-message result (for example a Command) is passed through
    unchanged: the wrapper cannot inspect it, and that residual is
    documented in docs/INTEGRATIONS.md.
    """
    if not isinstance(result, message_type):
        return result
    text = _extract_text(result.content)
    if text is not None:
        _observe(gate, lock, decision, text, tool)
        return result
    if gate.is_read_tool(tool):
        return message_type(
            content="Gate withheld an unobservable read result",
            tool_call_id=result.tool_call_id,
            status="error",
        )
    return result


def _evaluate(gate, lock, request, agent_id, tool_name):
    # The caller snapshots the tool name before evaluation: the
    # request must not be re-read after execution, when shared graph
    # state may have changed it, or the result would be classified by
    # a name the gate never evaluated.
    with lock:
        return gate.evaluate(
            tool=tool_name,
            arguments=request.tool_call["args"],
            call_id=request.tool_call["id"],
            agent_id=agent_id,
        )


def _blocked(message_type, request, decision):
    if decision.verdict == "deny":
        message = f"Gate deny: {', '.join(decision.reasons)}"
    else:
        message = "Gate approval required or approval was not granted"
    remedies = getattr(decision, "remedies", [])
    if remedies:
        message += " Next step: " + " ".join(remedies)
    return message_type(content=message, tool_call_id=request.tool_call["id"], status="error")


def _sync_approval(on_ask, decision):
    approval = on_ask(decision) if on_ask is not None else False
    if inspect.isawaitable(approval):
        if inspect.iscoroutine(approval):
            approval.close()
        raise TypeError("A synchronous approval hook must not return an awaitable")
    return approval


def _wrappers(gate, on_ask, agent_id):
    """Share interrupted approvals between sync and async execution of a node."""
    _, message_type = _framework()
    from langgraph.errors import GraphInterrupt

    lock = _gate_lock(gate)
    replay = _ApprovalReplay(gate, lock, agent_id)

    def wrapper(request, execute):
        tool_name = request.tool_call["name"]
        decision, checked, snapshot = replay.prepare(request, tool_name)
        allowed = decision.verdict == "allow"
        if decision.verdict == "ask":
            try:
                approval = _sync_approval(on_ask, decision)
            except GraphInterrupt:
                replay.remember(snapshot)
                raise
            allowed = _approved(approval) and _resolve(gate, lock, decision, approval)
        if not allowed:
            return _blocked(message_type, request, decision)
        result = execute(_checked_request(request, checked))
        return _read_result(
            gate, lock, result, message_type, decision, tool_name
        )

    async def async_wrapper(request, execute):
        tool_name = request.tool_call["name"]
        decision, checked, snapshot = replay.prepare(request, tool_name)
        allowed = decision.verdict == "allow"
        if decision.verdict == "ask":
            try:
                approval = on_ask(decision) if on_ask is not None else False
                if inspect.isawaitable(approval):
                    approval = await approval
            except GraphInterrupt:
                replay.remember(snapshot)
                raise
            allowed = _approved(approval) and _resolve(gate, lock, decision, approval)
        if not allowed:
            return _blocked(message_type, request, decision)
        result = await execute(_checked_request(request, checked))
        return _read_result(
            gate, lock, result, message_type, decision, tool_name
        )

    return wrapper, async_wrapper


def gate_wrap_tool_call(gate, *, on_ask=None, agent_id="langgraph"):
    """Create a synchronous LangGraph tool-call wrapper."""
    return _wrappers(gate, on_ask, agent_id)[0]


def gate_awrap_tool_call(gate, *, on_ask=None, agent_id="langgraph"):
    """Create an async LangGraph wrapper; approval hooks may be awaitable."""
    return _wrappers(gate, on_ask, agent_id)[1]


def gated_tool_node(gate, tools, *, on_ask=None, agent_id="langgraph", name="tools"):
    """Create a ToolNode guarded for both sync and async invocations."""
    node_type, _ = _framework()
    sync_wrapper, async_wrapper = _wrappers(gate, on_ask, agent_id)
    return node_type(
        tools,
        name=name,
        wrap_tool_call=sync_wrapper,
        awrap_tool_call=async_wrapper,
    )
