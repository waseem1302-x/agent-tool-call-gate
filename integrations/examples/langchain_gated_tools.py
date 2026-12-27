"""Run LangChain tools through the gate: allow, deny, and ask.

Requires the optional dependency: pip install "agent-tool-call-gate[langchain]"
Runs offline, no API key or LLM needed.
"""

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

try:
    from langchain_core.tools import StructuredTool
except ImportError:
    print('Missing dependency. Install: pip install "agent-tool-call-gate[langchain]"')
    raise SystemExit(1) from None

from agentgate import DEFAULT_POLICY, Gate
from integrations import GateBlockedError, GateCallbackHandler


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

    def send_email(to: str, subject: str, body: str) -> str:
        """A deterministic stub that runs only after approval."""
        executed.append("send_email")
        return "sent"

    with tempfile.TemporaryDirectory(prefix="gate-integration-") as directory:
        gate = Gate(DEFAULT_POLICY, Path(directory) / "audit.db")
        try:
            handler = GateCallbackHandler(gate, on_ask=lambda decision: True)
            config = {"callbacks": [handler]}
            tools = {
                fn.__name__: StructuredTool.from_function(fn)
                for fn in (read_file, delete_file, send_email)
            }
            print("ALLOWED:", tools["read_file"].invoke({"path": "/tmp/a.txt"}, config=config))
            try:
                tools["delete_file"].invoke({"path": "/tmp/a.txt"}, config=config)
                raise RuntimeError("the deletion was not denied by the gate")
            except GateBlockedError as exc:
                print("BLOCKED: delete_file denied by gate:", exc)
            print(
                "APPROVED:",
                tools["send_email"].invoke(
                    {"to": "ops@example.test", "subject": "hi", "body": "hello"},
                    config=config,
                ),
            )
            if executed != ["read_file", "send_email"]:
                raise RuntimeError(f"unexpected executions: {executed}")
        finally:
            gate.close()


if __name__ == "__main__":
    main()
