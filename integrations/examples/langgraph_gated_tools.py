"""Run a deterministic LangGraph with one allowed and one denied tool."""

import os
import sys
import tempfile
from pathlib import Path
from typing import Annotated, TypedDict

os.environ["LANGSMITH_TRACING"] = "false"
os.environ["LANGCHAIN_TRACING_V2"] = "false"
os.environ["LANGCHAIN_TRACING"] = "false"

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from langchain_core.messages import AIMessage
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages

from agentgate import DEFAULT_POLICY, Gate
from integrations import gated_tool_node


class State(TypedDict):
    messages: Annotated[list, add_messages]


def main() -> None:
    executed = []

    def read_file(path: str) -> str:
        """Return deterministic content without reading the filesystem."""
        executed.append("read_file")
        return "stub content"

    def delete_file(path: str) -> str:
        """A deterministic stub that must never run."""
        executed.append("delete_file")
        return "deleted"

    with tempfile.TemporaryDirectory(prefix="gate-integration-") as directory:
        gate = Gate(DEFAULT_POLICY, Path(directory) / "audit.db")
        try:
            graph = StateGraph(State)
            graph.add_node("tools", gated_tool_node(gate, [read_file, delete_file]))
            graph.add_edge(START, "tools")
            graph.add_edge("tools", END)
            message = AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "read_file",
                        "args": {"path": "/tmp/a.txt"},
                        "id": "read-1",
                        "type": "tool_call",
                    },
                    {
                        "name": "delete_file",
                        "args": {"path": "/tmp/a.txt"},
                        "id": "delete-1",
                        "type": "tool_call",
                    },
                ],
            )
            result = graph.compile().invoke({"messages": [message]})
            messages = {
                m.tool_call_id: m for m in result["messages"] if m.type == "tool"
            }
            if executed != ["read_file"] or messages["read-1"].status != "success":
                raise RuntimeError("the read was not allowed")
            denied = messages["delete-1"]
            if denied.status != "error" or "deny" not in denied.content.lower():
                raise RuntimeError("the deletion was not denied by the gate")
            print("ALLOWED: read_file executed")
            print("BLOCKED: delete_file denied by gate")
        finally:
            gate.close()


if __name__ == "__main__":
    main()
