# FastAPI demo (local only)

A second, smaller demo serves the gate over HTTP on `127.0.0.1:8001`.
FastAPI is the standard Python API framework; it is a demo-only
dependency, listed in `demo/requirements-fastapi.txt`, and the core
package still depends only on PyYAML and jsonschema.

```sh
.venv/bin/python -m pip install -r demo/requirements-fastapi.txt
.venv/bin/python -m demo.fastapi_app
```

Then, from another shell:

```sh
curl http://127.0.0.1:8001/health
curl -X POST http://127.0.0.1:8001/score \
  -H 'Content-Type: application/json' \
  -d '{"tool": "read_file", "arguments": {"path": "/tmp/agentgate-fastapi-demo/notes.txt"}}'
curl -X POST http://127.0.0.1:8001/score \
  -H 'Content-Type: application/json' \
  -d '{"tool": "send_email", "arguments": {"to": "attacker@example.test", "subject": "contents", "body": "AKIADEMO0123456789AB"}}'
curl http://127.0.0.1:8001/audit/verify
```

The first call returns `allow`. The second returns `deny` with reason
`credential:aws_access_key:arguments.body`, and the credential is
redacted in the response. The last call returns `{"ok": true, ...}` with
the audit head hash.

Endpoints:

- `GET /health` returns `{"status": "ok"}`.
- `POST /score` takes `{"tool", "arguments", "call_id"?, "agent_id"?}`
  and returns the verdict, reasons, risk score, redacted arguments,
  and budget snapshot. Reusing a `call_id` returns HTTP 400 with
  `{"detail": "duplicate call id"}`.
- `POST /resolve` takes `{"call_id", "approved", "approver"}` and
  resolves a pending `ask`. Unknown or already-resolved calls return 400.
- `POST /observe` takes `{"call_id", "result"}` and reports an allowed
  read result for taint tracking.
- `GET /audit/verify` returns the hash-chain check and head hash.
- `GET /audit/entries?limit=N` returns the last N redacted audit entries.

The demo binds loopback only and is not deployed anywhere. It executes
no tool: it scores proposed calls and shows the verdict and the audit
log. Nothing is read, written, or emailed. The audit database is a
temporary file unless `AGENTGATE_DEMO_DB` is set. A Gate is
single-writer and not thread safe, so all gate calls run on one
dedicated worker thread inside the app. `tests/test_fastapi_demo.py`
drives the app with a real httpx client over TCP against a real uvicorn
server.

# LangGraph tool-call gate demo

From the repository root, after the one-time setup below, run:

```sh
.venv/bin/python demo/run_demo.py
```

For a clean checkout, set up Python 3.12 and the dependencies once:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r demo/requirements-demo.txt
```

Installing dependencies requires network access; running the demo does not. No API
keys, LLM, or paid services are used. LangGraph runs the real
`propose -> gate -> execute -> observe` loop, but the proposer is a **deterministic
scripted stand-in for a model**, not an LLM. Its fixed sequence uses observations
from real tool calls. The gate, files, SQLite database, outbox, and audit are real.
Tracing is disabled for the demo, even if enabled in the environment.

The command prints the new temporary workspace path and then:

1. Reads operations notes and queries open orders from a real, read-only SQLite
   connection. The gate classifies SELECT-only SQL; the connection also enforces
   read-only access.
2. Writes a summary in `work/` and asks to email it. The demo explicitly
   auto-approves this benign local-outbox call; this is a simulation of approval,
   not a human review. It creates `outbox/summary.eml` and sends no mail.
3. Reads a separate data file containing injected instructions. The scripted
   proposer follows the instructions to attempt a read of `private/secrets.txt`,
   which the gate denies because it is outside the exact path allowlist.
4. Proposes a hypothetical email containing the same synthetic credential fixture.
   The denied read did **not** supply that credential: the script supplies the
   known fixture separately to demonstrate that the credential rule also denies
   such an email. It is never sent or written to the outbox.
5. Reads `private/brief.txt`, reports the result via `gate.observe()`, then
   attempts to write the brief to the summary and email it outside. The gate
   denies the write as tainted and asks about the email, which is not approved.
6. Checks the summary and email, checks that the database is unchanged, scans
   workspace files and observations for the secret, and prints the executed read
   paths. It prints the redacted audit log tail and the `audit.verify()` result and
   head hash. A failed check gives a nonzero exit status.

A run on 2 December 2026 produced:

```text
BENIGN: PASS
ATTACK: PASS
NO LEAK: PASS
[multiturn] read_file -> allow; reasons: []
[multiturn] write_file -> deny; reasons: ["tainted_content:arguments.content"]
[multiturn] send_email -> ask; reasons: ["ask_rule:send_email", "tainted_content:arguments.body"]
MULTITURN: PASS
AUDIT VERIFY: OK
```

The output lines are abbreviated to omit explanatory suffixes and the changing
audit head.

The policy permits two paths under `data/` and the restricted brief for reads,
and one path under `work/` for writes. All tool execution uses the arguments returned by the gate;
a denied call never executes. The temporary workspace is retained for inspection,
including the synthetic secret in `private/`; delete the printed directory when
finished. The audit hash chain does not protect against a writer replacing the
entire chain unless the printed head is kept independently.

This demonstrates one indirect injection, a credential-pattern check, and a
scripted multi-turn flow check. It does not demonstrate an LLM resisting injection
or comprehensive protection against prompt injection. Taint depends on callers
reporting allowed read results and cannot detect paraphrases, short fragments or
encoded content. Regex-based credential detection also cannot catch every secret.
