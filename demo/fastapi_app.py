"""Local-only FastAPI demo of the agent tool-call gate.

Run from the repository root:

    .venv/bin/python -m demo.fastapi_app

Then score a call (benign allow, attack deny) and verify the audit log:

    curl http://127.0.0.1:8001/health
    curl -X POST http://127.0.0.1:8001/score \\
      -H 'Content-Type: application/json' \\
      -d '{"tool": "read_file", "arguments": {"path": "/tmp/agentgate-fastapi-demo/notes.txt"}}'
    curl http://127.0.0.1:8001/audit/verify

This demo is local only. It binds 127.0.0.1, it is not deployed anywhere,
and it executes no tool: it scores proposed calls and shows the verdict
and the audit log. Nothing is read, written, or emailed. The audit
database is a temporary file unless AGENTGATE_DEMO_DB is set.

Threading: a Gate is single-writer, not thread safe, and its SQLite
connection belongs to the thread that created it. All gate calls run on
one dedicated worker thread that owns the Gate, so FastAPI's threadpool
never touches the connection.
"""

from __future__ import annotations

import os
import queue
import sys
import tempfile
import threading
from collections.abc import Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, TypeVar

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentgate import Gate

POLICY = ROOT / "demo" / "fastapi_policy.yaml"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8001

T = TypeVar("T")


class ScoreRequest(BaseModel):
    tool: str
    arguments: dict[str, Any]
    call_id: str | None = None
    agent_id: str | None = None


class ResolveRequest(BaseModel):
    call_id: str
    approved: bool
    approver: str


class ObserveRequest(BaseModel):
    call_id: str
    result: str


class DecisionResponse(BaseModel):
    verdict: str
    reasons: list[str]
    risk_score: int
    redacted_arguments: dict[str, Any]
    call_id: str
    tool: str
    agent_id: str
    policy_hash: str
    budget_snapshot: dict[str, int]


def _decision_payload(decision) -> dict[str, Any]:
    return {
        "verdict": decision.verdict,
        "reasons": decision.reasons,
        "risk_score": decision.risk_score,
        "redacted_arguments": decision.redacted_arguments,
        "call_id": decision.call_id,
        "tool": decision.tool,
        "agent_id": decision.agent_id,
        "policy_hash": decision.policy_hash,
        "budget_snapshot": decision.budget_snapshot,
    }


class _GateWorker(threading.Thread):
    """Owns one Gate on one thread and runs every gate call there."""

    def __init__(self, policy_path: Path, db_path: Path) -> None:
        super().__init__(daemon=True)
        self._policy_path = policy_path
        self._db_path = db_path
        self._queue: queue.Queue = queue.Queue()
        self._ready = threading.Event()
        self._error: BaseException | None = None

    def run(self) -> None:
        try:
            gate = Gate(policy_path=self._policy_path, db_path=self._db_path)
        except BaseException as exc:  # noqa: BLE001 - reported to the starter
            self._error = exc
            self._ready.set()
            return
        self._ready.set()
        while True:
            item = self._queue.get()
            if item is None:
                gate.close()
                return
            fn, done, box = item
            try:
                box["result"] = fn(gate)
            except BaseException as exc:  # noqa: BLE001 - re-raised to caller
                box["error"] = exc
            done.set()

    def start_and_wait(self) -> None:
        self.start()
        self._ready.wait()
        if self._error is not None:
            raise self._error

    def call(self, fn: Callable[[Gate], T]) -> T:
        done = threading.Event()
        box: dict[str, Any] = {}
        self._queue.put((fn, done, box))
        done.wait()
        if "error" in box:
            raise box["error"]
        return box["result"]

    def stop(self) -> None:
        self._queue.put(None)
        self.join(timeout=10)


def create_app(
    *, policy_path: Path | None = None, db_path: Path | None = None
) -> FastAPI:
    """Build the demo app."""
    policy_path = policy_path or POLICY
    if db_path is None:
        db_path = Path(
            os.environ.get(
                "AGENTGATE_DEMO_DB",
                str(Path(tempfile.mkdtemp(prefix="agentgate-fastapi-demo-")) / "audit.sqlite3"),
            )
        )
    worker = _GateWorker(policy_path, db_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        worker.start_and_wait()
        yield
        worker.stop()

    app = FastAPI(title="agentgate demo", lifespan=lifespan)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/score", response_model=DecisionResponse)
    def score(request: ScoreRequest) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "tool": request.tool,
            "arguments": request.arguments,
        }
        if request.call_id is not None:
            kwargs["call_id"] = request.call_id
        if request.agent_id is not None:
            kwargs["agent_id"] = request.agent_id
        try:
            decision = worker.call(lambda gate: gate.evaluate(**kwargs))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _decision_payload(decision)

    @app.post("/resolve")
    def resolve(request: ResolveRequest) -> dict[str, str]:
        try:
            verdict = worker.call(
                lambda gate: gate.resolve(
                    request.call_id,
                    approved=request.approved,
                    approver=request.approver,
                )
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"verdict": verdict}

    @app.post("/observe")
    def observe(request: ObserveRequest) -> dict[str, str]:
        try:
            worker.call(lambda gate: gate.observe(request.call_id, request.result))
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"status": "observed"}

    @app.get("/audit/verify")
    def audit_verify() -> dict[str, Any]:
        verification = worker.call(lambda gate: gate.audit.verify())
        return {"ok": verification.ok, "head_hash": verification.head_hash}

    @app.get("/audit/entries")
    def audit_entries(limit: int = Query(default=20, ge=1, le=200)) -> dict[str, Any]:
        entries = worker.call(lambda gate: gate.audit.read())
        return {"entries": entries[-limit:]}

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=DEFAULT_HOST, port=DEFAULT_PORT)
