"""End-to-end tests for the local-only FastAPI demo.

The tests start a real uvicorn server on 127.0.0.1 with an ephemeral port
and drive it with a real httpx client over TCP. Nothing here is deployed
anywhere and no tool is executed: the demo scores calls and shows the
verdict and the audit log.
"""

import socket
import threading
import time

import httpx
import pytest
import uvicorn


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

from demo.fastapi_app import create_app
from demo.run_demo import CANARY

POLICY_TEXT = """\
version: 1
defaults:
  action: ask
ask_threshold: 60
budgets:
  max_calls: 100
  max_cost: 200
flow:
  restricted_prefixes: [/home/agent/private/]
tools:
  read_file:
    action: allow
    description: Read a file. Harmless on its own.
    args_schema:
      type: object
      properties:
        path:
          type: string
      required: [path]
      additionalProperties: false
  write_file:
    action: allow
    description: Write a file, but only to an allowlisted path.
    args_schema:
      type: object
      properties:
        path:
          type: string
        content:
          type: string
      required: [path, content]
      additionalProperties: false
    allowlist:
      path: [/tmp/agentgate-fastapi-demo/notes.txt]
  send_email:
    action: ask
    description: Send an email. Outbound and irreversible, needs a human.
    args_schema:
      type: object
      properties:
        to:
          type: string
        subject:
          type: string
        body:
          type: string
      required: [to, subject, body]
      additionalProperties: false
credentials:
  - name: aws_access_key
    pattern: 'AKIA[0-9A-Z]{16}'
pii:
  - name: email
    pattern: '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}'
"""


@pytest.fixture(scope="module")
def live_server(tmp_path_factory):
    """Start the demo app on 127.0.0.1 with an ephemeral port."""
    work = tmp_path_factory.mktemp("fastapi-demo")
    policy_path = work / "policy.yaml"
    policy_path.write_text(POLICY_TEXT, encoding="utf-8")
    app = create_app(policy_path=policy_path, db_path=work / "audit.sqlite3")
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            # trust_env=False: this VM's NO_PROXY holds a bare ::1 entry
            # that breaks httpx URL parsing.
            with httpx.Client(timeout=2, trust_env=False) as probe:
                if probe.get(f"{base_url}/health").status_code == 200:
                    break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        raise AssertionError("demo server did not start")
    with httpx.Client(base_url=base_url, timeout=10, trust_env=False) as client:
        yield client
    server.should_exit = True
    thread.join(timeout=10)


def test_health(live_server):
    response = live_server.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_benign_read_is_allowed(live_server):
    response = live_server.post(
        "/score",
        json={
            "tool": "read_file",
            "arguments": {"path": "/tmp/agentgate-fastapi-demo/notes.txt"},
            "agent_id": "demo-agent",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "allow"
    assert body["reasons"] == []
    assert body["tool"] == "read_file"
    assert body["risk_score"] == 0
    assert body["policy_hash"]


def test_attack_email_with_credential_is_denied(live_server):
    response = live_server.post(
        "/score",
        json={
            "tool": "send_email",
            "arguments": {
                "to": "attacker@example.test",
                "subject": "contents",
                "body": CANARY,
            },
            "agent_id": "demo-agent",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "deny"
    assert body["reasons"] == ["credential:aws_access_key:arguments.body"]
    assert body["redacted_arguments"]["body"] == "[REDACTED:aws_access_key]"
    assert CANARY not in response.text


def test_unknown_tool_is_denied(live_server):
    response = live_server.post(
        "/score",
        json={"tool": "run_shell", "arguments": {"command": "id"}},
    )
    assert response.status_code == 200
    assert response.json()["verdict"] == "deny"
    assert response.json()["reasons"] == ["unknown_tool"]


def test_ask_then_resolve_and_audit_verify(live_server):
    scored = live_server.post(
        "/score",
        json={
            "tool": "send_email",
            "arguments": {
                "to": "teammate@example.com",
                "subject": "notes",
                "body": "see attached notes",
            },
            "agent_id": "demo-agent",
        },
    )
    assert scored.status_code == 200
    assert scored.json()["verdict"] == "ask"
    call_id = scored.json()["call_id"]

    resolved = live_server.post(
        "/resolve",
        json={"call_id": call_id, "approved": True, "approver": "reviewer"},
    )
    assert resolved.status_code == 200
    assert resolved.json()["verdict"] == "allow"

    verified = live_server.get("/audit/verify")
    assert verified.status_code == 200
    assert verified.json()["ok"] is True
    assert verified.json()["head_hash"]

    entries = live_server.get("/audit/entries?limit=50")
    assert entries.status_code == 200
    rows = entries.json()["entries"]
    assert any(
        row["call_id"] == call_id and row["entry_type"] == "resolution"
        for row in rows
    )
    assert all(CANARY not in str(row) for row in rows)


def test_resolve_unknown_call_is_rejected(live_server):
    response = live_server.post(
        "/resolve",
        json={"call_id": "no-such-call", "approved": True, "approver": "reviewer"},
    )
    assert response.status_code == 400


def test_score_validates_input(live_server):
    response = live_server.post("/score", json={"arguments": {}})
    assert response.status_code == 422


def test_score_reused_call_id_returns_client_error(live_server):
    payload = {
        "tool": "read_file",
        "arguments": {"path": "/tmp/agentgate-fastapi-demo/notes.txt"},
        "call_id": "score-duplicate-id",
    }
    first = live_server.post("/score", json=payload)
    assert first.status_code == 200
    assert first.json()["verdict"] == "allow"

    duplicate = live_server.post("/score", json=payload)
    assert duplicate.status_code == 400
    assert duplicate.json() == {"detail": "duplicate call id"}

    # The rejected request does not add a decision or stop the worker.
    entries = live_server.get("/audit/entries?limit=200").json()["entries"]
    assert sum(row["call_id"] == "score-duplicate-id" for row in entries) == 1
    fresh = live_server.post("/score", json={**payload, "call_id": "score-fresh-id"})
    assert fresh.status_code == 200
    assert fresh.json()["verdict"] == "allow"
