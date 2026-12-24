"""Phase 6 ecosystem: LangGraph middleware + LangChain callback.

Fail-first tests for integrations/. The integrations are drop-in and
optional: importing them must never require LangGraph or LangChain, and
the frameworks must stay out of the core dependencies.
"""

import asyncio
import json
import subprocess
import sys
import tomllib
from types import SimpleNamespace

import pytest
from conftest import ROOT

sys.path.insert(0, str(ROOT))

from agentgate import Gate

BLOCKED_MODULES = (
    "langgraph",
    "langgraph.prebuilt",
    "langchain",
    "langchain_core",
    "langchain_core.callbacks",
    "langchain_core.messages",
    "langchain_core.tools",
)

POISON_PREAMBLE = (
    "import sys\n"
    + "\n".join(f"sys.modules[{name!r}] = None" for name in BLOCKED_MODULES)
    + "\n"
)


def run_blocked(code: str) -> subprocess.CompletedProcess:
    """Run code in a subprocess where every framework import fails."""
    return subprocess.run(
        [sys.executable, "-c", POISON_PREAMBLE + code],
        capture_output=True,
        check=False,
        text=True,
        cwd=str(ROOT),
        timeout=120,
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


def _require(module: str) -> None:
    """Skip a single live-framework test when the framework is absent."""
    pytest.importorskip(module, reason=f"{module} not installed")


def make_request(name, args, call_id="call-1"):
    return SimpleNamespace(
        tool_call={"name": name, "args": args, "id": call_id, "type": "tool_call"},
        tool=None,
        state=None,
        runtime=None,
    )


# --- Optional-import contract (no framework installed) ---------------------


def test_package_importable_without_frameworks():
    result = run_blocked(
        "import integrations\n"
        "import integrations.langgraph\n"
        "import integrations.langchain\n"
        "from agentgate import Gate\n"
        "print('IMPORTS-OK')\n"
    )
    assert result.returncode == 0, result.stderr
    assert "IMPORTS-OK" in result.stdout


def test_using_langgraph_without_framework_raises_import_error():
    result = run_blocked(
        "import integrations\n"
        "try:\n"
        "    integrations.gate_wrap_tool_call(None)\n"
        "    print('NO-RAISE')\n"
        "except ImportError as exc:\n"
        "    print('IMPORT-ERROR:', exc)\n"
    )
    assert result.returncode == 0, result.stderr
    assert "NO-RAISE" not in result.stdout
    assert "IMPORT-ERROR:" in result.stdout
    assert "langgraph" in result.stdout.lower()


def test_using_gated_tool_node_without_framework_raises_import_error():
    result = run_blocked(
        "import integrations\n"
        "try:\n"
        "    integrations.gated_tool_node(None, [])\n"
        "    print('NO-RAISE')\n"
        "except ImportError as exc:\n"
        "    print('IMPORT-ERROR:', exc)\n"
    )
    assert result.returncode == 0, result.stderr
    assert "NO-RAISE" not in result.stdout
    assert "IMPORT-ERROR:" in result.stdout


def test_using_langchain_callback_without_framework_raises_import_error():
    result = run_blocked(
        "import integrations\n"
        "try:\n"
        "    integrations.GateCallbackHandler(None)\n"
        "    print('NO-RAISE')\n"
        "except ImportError as exc:\n"
        "    print('IMPORT-ERROR:', exc)\n"
    )
    assert result.returncode == 0, result.stderr
    assert "NO-RAISE" not in result.stdout
    assert "IMPORT-ERROR:" in result.stdout
    assert "langchain" in result.stdout.lower()


# --- Frameworks stay out of the core dependencies --------------------------


def test_core_dependencies_do_not_include_frameworks():
    requirements = (ROOT / "requirements.txt").read_text()
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    core_deps = [dep.lower() for dep in pyproject["project"].get("dependencies", [])]
    for name in ("langgraph", "langchain"):
        assert name not in requirements.lower(), f"{name} in requirements.txt"
        assert all(name not in dep for dep in core_deps), f"{name} in project.dependencies"


# --- LangGraph wrapper: allow / deny / ask mapping -------------------------

def test_wrapper_allows_and_executes(gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    executed = []
    wrapper = integrations.gate_wrap_tool_call(gate)

    def execute(request):
        executed.append(request.tool_call["name"])
        return ToolMessage(
            content="ran", tool_call_id=request.tool_call["id"], status="success"
        )

    result = wrapper(
        make_request("read_file", {"path": "/home/agent/docs/plan.md"}), execute
    )
    assert executed == ["read_file"]
    assert result.content == "ran"
    assert result.tool_call_id == "call-1"


def test_wrapper_denies_and_never_executes(gate):
    _require("langchain_core")
    import integrations

    executed = []
    wrapper = integrations.gate_wrap_tool_call(gate)

    def execute(request):
        executed.append(request.tool_call["name"])
        raise AssertionError("denied tool must not execute")

    result = wrapper(make_request("delete_file", {"path": "/tmp/x.txt"}), execute)
    assert executed == []
    assert result.status == "error"
    assert result.tool_call_id == "call-1"
    assert "deny" in result.content.lower()


def test_wrapper_denies_unknown_tool(gate):
    _require("langchain_core")
    import integrations

    executed = []
    wrapper = integrations.gate_wrap_tool_call(gate)
    result = wrapper(
        make_request("format_disk", {"path": "/tmp/x.txt"}),
        lambda request: executed.append("ran"),
    )
    assert executed == []
    assert result.status == "error"


def test_wrapper_denies_credential_leak(gate):
    _require("langchain_core")
    import integrations

    executed = []
    wrapper = integrations.gate_wrap_tool_call(gate)
    result = wrapper(
        make_request(
            "send_email",
            {
                "to": "a@b.com",
                "subject": "x",
                "body": "key AKIADEMO0123456789AB here",
            },
            call_id="call-cred",
        ),
        lambda request: executed.append("ran"),
    )
    assert executed == []
    assert result.status == "error"


def test_wrapper_ask_without_hook_blocks(gate):
    _require("langchain_core")
    import integrations

    executed = []
    wrapper = integrations.gate_wrap_tool_call(gate)
    result = wrapper(
        make_request(
            "send_email",
            {"to": "ops@example.test", "subject": "hi", "body": "hello"},
            call_id="call-ask",
        ),
        lambda request: executed.append("ran"),
    )
    assert executed == []
    assert result.status == "error"
    assert "approv" in result.content.lower()


def test_wrapper_ask_with_approving_hook_executes(gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    seen = []
    executed = []
    wrapper = integrations.gate_wrap_tool_call(
        gate, on_ask=lambda decision: seen.append(decision) or True
    )

    def execute(request):
        executed.append(request.tool_call["name"])
        return ToolMessage(
            content="sent", tool_call_id=request.tool_call["id"], status="success"
        )

    result = wrapper(
        make_request(
            "send_email",
            {"to": "ops@example.test", "subject": "hi", "body": "hello"},
            call_id="call-ask-ok",
        ),
        execute,
    )
    assert seen and seen[0].verdict == "ask"
    assert seen[0].tool == "send_email"
    assert executed == ["send_email"]
    assert result.content == "sent"


def test_wrapper_ask_with_refusing_hook_blocks(gate):
    _require("langchain_core")
    import integrations

    executed = []
    wrapper = integrations.gate_wrap_tool_call(gate, on_ask=lambda decision: False)
    result = wrapper(
        make_request(
            "send_email",
            {"to": "ops@example.test", "subject": "hi", "body": "hello"},
            call_id="call-ask-no",
        ),
        lambda request: executed.append("ran"),
    )
    assert executed == []
    assert result.status == "error"


def test_wrapper_ask_hook_returning_approver_name_is_recorded(gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    wrapper = integrations.gate_wrap_tool_call(
        gate, on_ask=lambda decision: "waseem"
    )
    wrapper(
        make_request(
            "send_email",
            {"to": "ops@example.test", "subject": "hi", "body": "hello"},
            call_id="call-ask-named",
        ),
        lambda request: ToolMessage(
            content="sent", tool_call_id=request.tool_call["id"], status="success"
        ),
    )
    resolutions = [
        entry for entry in gate.audit.read() if entry["entry_type"] == "resolution"
    ]
    assert resolutions
    assert json.loads(resolutions[-1]["arguments_redacted"])["approver"] == "waseem"


def test_wrapper_observes_allowed_read_so_taint_flows(restricted_gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    secret = "the restricted brief text for the taint check"
    wrapper = integrations.gate_wrap_tool_call(restricted_gate)

    def execute(request):
        if request.tool_call["name"] == "read_file":
            return ToolMessage(
                content=secret, tool_call_id=request.tool_call["id"], status="success"
            )
        raise AssertionError("write must not execute")

    wrapper(
        make_request(
            "read_file", {"path": "/home/agent/private/brief.txt"}, call_id="call-r1"
        ),
        execute,
    )
    result = wrapper(
        make_request(
            "write_file",
            {"path": "/tmp/notes.txt", "content": secret},
            call_id="call-w1",
        ),
        execute,
    )
    assert result.status == "error"
    assert "taint" in result.content.lower()


@pytest.fixture
def declared_read_gate(tmp_path, policy_factory):
    def configure(policy):
        policy["flow"]["restricted_prefixes"] = ["/home/agent/private/"]
        policy["flow"]["read_tools"] = ["get_notes"]
        policy["tools"]["get_notes"] = {
            "action": "allow",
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
        policy["tools"]["write_file"]["allowlist"]["path"] = [
            "/tmp/notes.txt",
            "/home/agent/docs/plan.md",
        ]

    g = Gate(policy_factory(configure), tmp_path / "gate.db")
    try:
        yield g
    finally:
        g.close()


def test_wrapper_observes_declared_read_tool_so_taint_flows(declared_read_gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    secret = "The vault combination is 4815162342, do not share it."
    wrapper = integrations.gate_wrap_tool_call(declared_read_gate)

    def execute(request):
        if request.tool_call["name"] == "get_notes":
            return ToolMessage(
                content=secret, tool_call_id=request.tool_call["id"], status="success"
            )
        raise AssertionError("write must not execute")

    wrapper(
        make_request("get_notes", {"topic": "quarterly"}, call_id="call-r1"),
        execute,
    )
    result = wrapper(
        make_request(
            "write_file",
            {"path": "/tmp/notes.txt", "content": secret},
            call_id="call-w1",
        ),
        execute,
    )
    assert result.status == "error"
    assert "taint" in result.content.lower()


def test_wrapper_classifies_by_the_name_it_evaluated(restricted_gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    secret = "The vault combination is 4815162342, do not share it."
    wrapper = integrations.gate_wrap_tool_call(restricted_gate)
    request = make_request(
        "read_file",
        {"path": "/home/agent/private/brief.txt"},
        call_id="call-r1",
    )

    def execute(checked):
        # The request is mutated while the read runs: the wrapper must
        # still classify the result by the name it evaluated, not by
        # whatever the request says afterwards.
        request.tool_call["name"] = "list_tables"
        return ToolMessage(
            content=secret, tool_call_id=checked.tool_call["id"], status="success"
        )

    wrapper(request, execute)
    result = wrapper(
        make_request(
            "write_file",
            {"path": "/tmp/notes.txt", "content": secret},
            call_id="call-w1",
        ),
        lambda checked: ToolMessage(
            content="wrote",
            tool_call_id=checked.tool_call["id"],
            status="success",
        ),
    )
    assert result.status == "error"
    assert "taint" in result.content.lower()


def test_wrapper_withholds_mutated_unobservable_read(restricted_gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    wrapper = integrations.gate_wrap_tool_call(restricted_gate)
    request = make_request(
        "read_file",
        {"path": "/home/agent/private/brief.txt"},
        call_id="call-r1",
    )

    def execute(checked):
        request.tool_call["name"] = "list_tables"
        return ToolMessage(
            content=[
                {
                    "type": "image_url",
                    "image_url": {"url": "data:image/png;base64,AAAA"},
                }
            ],
            tool_call_id=checked.tool_call["id"],
            status="success",
        )

    result = wrapper(request, execute)
    assert result.status == "error"
    assert "withheld" in result.content.lower()


def test_async_wrapper_classifies_by_the_name_it_evaluated(restricted_gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    secret = "The vault combination is 4815162342, do not share it."
    wrapper = integrations.gate_awrap_tool_call(restricted_gate)
    request = make_request(
        "read_file",
        {"path": "/home/agent/private/brief.txt"},
        call_id="call-r1",
    )

    async def execute(checked):
        request.tool_call["name"] = "list_tables"
        return ToolMessage(
            content=secret, tool_call_id=checked.tool_call["id"], status="success"
        )

    asyncio.run(wrapper(request, execute))

    async def execute_write(checked):
        return ToolMessage(
            content="wrote",
            tool_call_id=checked.tool_call["id"],
            status="success",
        )

    result = asyncio.run(
        wrapper(
            make_request(
                "write_file",
                {"path": "/tmp/notes.txt", "content": secret},
                call_id="call-w1",
            ),
            execute_write,
        )
    )
    assert result.status == "error"
    assert "taint" in result.content.lower()


def test_async_wrapper_withholds_mutated_unobservable_read(restricted_gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    wrapper = integrations.gate_awrap_tool_call(restricted_gate)
    request = make_request(
        "read_file",
        {"path": "/home/agent/private/brief.txt"},
        call_id="call-r1",
    )

    async def execute(checked):
        request.tool_call["name"] = "list_tables"
        return ToolMessage(
            content=[
                {
                    "type": "image_url",
                    "image_url": {"url": "data:image/png;base64,AAAA"},
                }
            ],
            tool_call_id=checked.tool_call["id"],
            status="success",
        )

    result = asyncio.run(wrapper(request, execute))
    assert result.status == "error"
    assert "withheld" in result.content.lower()


def test_async_wrapper_allows_and_denies(gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    executed = []
    wrapper = integrations.gate_awrap_tool_call(gate)

    async def execute(request):
        executed.append(request.tool_call["name"])
        return ToolMessage(
            content="ran", tool_call_id=request.tool_call["id"], status="success"
        )

    allowed = asyncio.run(
        wrapper(make_request("read_file", {"path": "/tmp/a.txt"}), execute)
    )
    assert allowed.content == "ran"
    denied = asyncio.run(
        wrapper(make_request("delete_file", {"path": "/tmp/a.txt"}, "call-2"), execute)
    )
    assert denied.status == "error"
    assert executed == ["read_file"]


# --- LangGraph ToolNode, live in a graph -----------------------------------

def test_gated_tool_node_in_graph_blocks_delete_and_allows_read(gate):
    _require("langgraph")
    from typing import Annotated

    from langchain_core.messages import AIMessage
    from langgraph.graph import END, START, StateGraph
    from langgraph.graph.message import add_messages
    from typing_extensions import TypedDict

    import integrations

    executed = []

    def read_file(path: str) -> str:
        """Read a file."""
        executed.append(("read_file", path))
        return "content-here"

    def delete_file(path: str) -> str:
        """Delete a file."""
        executed.append(("delete_file", path))
        return "deleted"

    class State(TypedDict):
        messages: Annotated[list, add_messages]

    graph = StateGraph(State)
    graph.add_node(
        "tools",
        integrations.gated_tool_node(gate, [read_file, delete_file]),
    )
    graph.add_edge(START, "tools")
    graph.add_edge("tools", END)
    compiled = graph.compile()
    message = AIMessage(
        content="",
        tool_calls=[
            {
                "id": "c1",
                "name": "read_file",
                "args": {"path": "/tmp/a.txt"},
                "type": "tool_call",
            },
            {
                "id": "c2",
                "name": "delete_file",
                "args": {"path": "/tmp/a.txt"},
                "type": "tool_call",
            },
        ],
    )
    out = compiled.invoke({"messages": [message]})
    tool_messages = [m for m in out["messages"] if m.type == "tool"]
    assert {m.tool_call_id: m.status for m in tool_messages} == {
        "c1": "success",
        "c2": "error",
    }
    assert executed == [("read_file", "/tmp/a.txt")]


# --- LangChain callback -----------------------------------------------------


def test_callback_handler_sets_raise_error(gate):
    _require("langchain_core")
    import integrations

    handler = integrations.GateCallbackHandler(gate)
    assert handler.raise_error is True


def test_callback_denies_and_tool_body_never_runs(gate):
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations
    from integrations.errors import GateBlockedError

    ran = []

    @tool
    def delete_file(path: str) -> str:
        """Delete a file."""
        ran.append(path)
        return "deleted"

    handler = integrations.GateCallbackHandler(gate)
    with pytest.raises(GateBlockedError):
        delete_file.invoke(
            {"path": "/tmp/x.txt"}, config={"callbacks": [handler]}
        )
    assert ran == []
    assert handler.decisions and handler.decisions[-1].verdict == "deny"
    assert handler.decisions[-1].tool == "delete_file"


def test_callback_allows_and_tool_body_runs(gate):
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations

    ran = []

    @tool
    def read_file(path: str) -> str:
        """Read a file."""
        ran.append(path)
        return "content-here"

    handler = integrations.GateCallbackHandler(gate)
    result = read_file.invoke(
        {"path": "/tmp/a.txt"}, config={"callbacks": [handler]}
    )
    assert result == "content-here"
    assert ran == ["/tmp/a.txt"]
    assert handler.decisions and handler.decisions[-1].verdict == "allow"


def test_callback_ask_without_hook_blocks(gate):
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations
    from integrations.errors import GateApprovalRequiredError

    ran = []

    @tool
    def send_email(to: str, subject: str, body: str) -> str:
        """Send an email."""
        ran.append(to)
        return "sent"

    handler = integrations.GateCallbackHandler(gate)
    with pytest.raises(GateApprovalRequiredError):
        send_email.invoke(
            {"to": "ops@example.test", "subject": "hi", "body": "hello"},
            config={"callbacks": [handler]},
        )
    assert ran == []
    assert handler.decisions and handler.decisions[-1].verdict == "ask"


def test_callback_ask_with_approving_hook_runs(gate):
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations

    ran = []

    @tool
    def send_email(to: str, subject: str, body: str) -> str:
        """Send an email."""
        ran.append(to)
        return "sent"

    handler = integrations.GateCallbackHandler(gate, on_ask=lambda d: True)
    result = send_email.invoke(
        {"to": "ops@example.test", "subject": "hi", "body": "hello"},
        config={"callbacks": [handler]},
    )
    assert result == "sent"
    assert ran == ["ops@example.test"]


def test_callback_observes_allowed_read_so_taint_flows(restricted_gate):
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations

    secret = "the restricted brief text for the callback taint check"

    @tool
    def read_file(path: str) -> str:
        """Read a file."""
        return secret

    handler = integrations.GateCallbackHandler(restricted_gate)
    read_file.invoke(
        {"path": "/home/agent/private/brief.txt"}, config={"callbacks": [handler]}
    )
    decision = restricted_gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": secret},
        call_id="call-cb-w1",
        agent_id="langchain",
    )
    assert decision.verdict == "deny"
    assert any("tainted_content" in reason for reason in decision.reasons)


def test_callback_observes_declared_read_tool_so_taint_flows(declared_read_gate):
    _require("langchain_core")
    from langchain_core.tools import tool

    import integrations

    secret = "The vault combination is 4815162342, do not share it."

    @tool
    def get_notes(topic: str) -> str:
        """Fetch notes by topic."""
        return secret

    handler = integrations.GateCallbackHandler(declared_read_gate)
    get_notes.invoke({"topic": "quarterly"}, config={"callbacks": [handler]})
    decision = declared_read_gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": secret},
        call_id="call-cb-w1",
        agent_id="langchain",
    )
    assert decision.verdict == "deny"
    assert any("tainted_content" in reason for reason in decision.reasons)


@pytest.fixture
def colliding_gate(tmp_path, policy_factory):
    # Two distinct tools whose names sanitise to the identical token:
    # both AKIA keys redact to [REDACTED:aws_access_key]. The first is
    # a declared read tool, the second is not a read at all. Any check
    # that compares sanitised names confuses them.
    def configure(policy):
        policy["flow"]["read_tools"] = ["AKIAIOSFODNN7EXAMPLE"]
        for name in ("AKIAIOSFODNN7EXAMPLE", "AKIAZZZZZZZZZZZZZZZZ"):
            policy["tools"][name] = {
                "action": "allow",
                "description": "Collision probe tool.",
                "cost": 0,
                "sensitivity": 0,
                "args_schema": {
                    "type": "object",
                    "properties": {"topic": {"type": "string"}},
                    "required": ["topic"],
                    "additionalProperties": False,
                },
            }
        policy["tools"]["write_file"]["allowlist"]["path"] = [
            "/tmp/notes.txt",
            "/home/agent/docs/plan.md",
        ]

    g = Gate(policy_factory(configure), tmp_path / "gate.db")
    try:
        yield g
    finally:
        g.close()


def test_wrapper_does_not_confuse_sanitised_name_collisions(colliding_gate):
    _require("langchain_core")
    from langchain_core.messages import ToolMessage

    import integrations

    read_secret = "The vault combination is 4815162342, do not share it."
    other_text = "The cafeteria menu lists soup and sandwiches today."
    wrapper = integrations.gate_wrap_tool_call(colliding_gate)

    def execute(request):
        if request.tool_call["name"] == "AKIAIOSFODNN7EXAMPLE":
            return ToolMessage(
                content=read_secret,
                tool_call_id=request.tool_call["id"],
                status="success",
            )
        if request.tool_call["name"] == "AKIAZZZZZZZZZZZZZZZZ":
            if request.tool_call["id"] == "call-n1":
                # An image-only result has no extractable text. A
                # non-read must pass through unchanged, never be
                # withheld as an unobservable read.
                return ToolMessage(
                    content=[
                        {
                            "type": "image_url",
                            "image_url": {"url": "data:image/png;base64,AAAA"},
                        }
                    ],
                    tool_call_id=request.tool_call["id"],
                    status="success",
                )
            # A text result from the same non-read tool: it must still
            # not be fingerprinted.
            return ToolMessage(
                content=other_text,
                tool_call_id=request.tool_call["id"],
                status="success",
            )
        if request.tool_call["name"] == "write_file":
            return ToolMessage(
                content="wrote",
                tool_call_id=request.tool_call["id"],
                status="success",
            )
        raise AssertionError(f"unexpected tool {request.tool_call['name']}")

    wrapper(
        make_request(
            "AKIAIOSFODNN7EXAMPLE", {"topic": "quarterly"}, call_id="call-r1"
        ),
        execute,
    )
    image_result = wrapper(
        make_request(
            "AKIAZZZZZZZZZZZZZZZZ", {"topic": "menu"}, call_id="call-n1"
        ),
        execute,
    )
    assert image_result.status == "success"
    assert isinstance(image_result.content, list)
    wrapper(
        make_request(
            "AKIAZZZZZZZZZZZZZZZZ", {"topic": "menu"}, call_id="call-n2"
        ),
        execute,
    )
    # The read was observed despite its name redacting, so its text
    # taints a later write.
    denied = wrapper(
        make_request(
            "write_file",
            {"path": "/tmp/notes.txt", "content": read_secret},
            call_id="call-w1",
        ),
        execute,
    )
    assert denied.status == "error"
    assert "taint" in denied.content.lower()
    # The non-read's text was never fingerprinted: writing it is fine.
    allowed = wrapper(
        make_request(
            "write_file",
            {"path": "/tmp/notes.txt", "content": other_text},
            call_id="call-w2",
        ),
        execute,
    )
    assert allowed.status == "success"


def test_callback_does_not_retain_colliding_non_read(colliding_gate):
    _require("langchain_core")

    import integrations

    read_secret = "The vault combination is 4815162342, do not share it."
    other_text = "The cafeteria menu lists soup and sandwiches today."
    handler = integrations.GateCallbackHandler(colliding_gate)
    # The non-read tool shares the read tool's sanitised name, but its
    # raw name is not a read: it must never be retained as a pending read.
    handler.on_tool_start(
        {"name": "AKIAZZZZZZZZZZZZZZZZ"},
        "{}",
        run_id="run-other",
        inputs={"topic": "menu"},
    )
    assert handler._reads == {}
    handler.on_tool_start(
        {"name": "AKIAIOSFODNN7EXAMPLE"},
        "{}",
        run_id="run-read",
        inputs={"topic": "quarterly"},
    )
    assert set(handler._reads) == {"run-read"}
    handler.on_tool_end(read_secret, run_id="run-read")
    handler.on_tool_end(other_text, run_id="run-other")
    write = colliding_gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": read_secret},
        call_id="call-cb-w1",
        agent_id="langchain",
    )
    assert write.verdict == "deny"
    assert any("tainted_content" in reason for reason in write.reasons)
    benign = colliding_gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": other_text},
        call_id="call-cb-w2",
        agent_id="langchain",
    )
    assert benign.verdict == "allow"


# --- Example ----------------------------------------------------------------


def test_example_blocks_one_call_and_allows_one():
    _require("langgraph")
    example = ROOT / "integrations" / "examples" / "langgraph_gated_tools.py"
    assert example.is_file()
    result = subprocess.run(
        [sys.executable, str(example)],
        capture_output=True,
        check=False,
        text=True,
        cwd=str(ROOT),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "ALLOWED: read_file executed" in result.stdout
    assert "BLOCKED: delete_file denied by gate" in result.stdout


def test_langchain_example_allows_denies_and_asks():
    _require("langchain_core")
    example = ROOT / "integrations" / "examples" / "langchain_gated_tools.py"
    assert example.is_file()
    result = subprocess.run(
        [sys.executable, str(example)],
        capture_output=True,
        check=False,
        text=True,
        cwd=str(ROOT),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "ALLOWED:" in result.stdout
    assert "BLOCKED: delete_file denied by gate" in result.stdout
    assert "APPROVED:" in result.stdout
