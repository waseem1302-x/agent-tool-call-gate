# API reference

The public surface of `agentgate`. Everything below is imported from
the top-level package unless stated otherwise. Every Python example in
this file is executed by `docs/api_examples.py`, which extracts the
`python` code blocks, runs them, and writes the recorded output to
`docs/API_EXAMPLES_OUTPUT.md`. `tests/test_api_docs.py` re-runs the
script and fails if the recorded output changes. Shell blocks are setup
commands, not API examples; the behaviours they start are covered by
the test suite.

```sh
pip install agent-tool-call-gate
```

The import name is `agentgate`. The install name differs because
`agentgate` is already taken on PyPI by an unrelated project. See
`docs/PYPI_NAME.md`.

## Gate

`Gate` is the whole public surface for decisions. One instance owns
one policy file and one audit database file. It is single-writer and
not thread safe: use one gate per thread and one writer per database
file.

```python
import tempfile
from pathlib import Path

from agentgate import Gate

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
gate = Gate(policy_path="policies/default.yaml", db_path=work / "audit.sqlite3")
print("policy version:", gate.policy.version)
print("tools:", len(gate.policy.tools))
gate.close()
```

`db_path` defaults to `agentgate.db` in the current working directory.
Relative policy paths are anchored to the working directory at load time,
so changing directories later does not invalidate an unchanged policy.
Approvals still recheck the original file, including its current symlink target.
`Gate` exposes `gate.policy` (the loaded `Policy`) and `gate.audit`
(the `AuditLog`). Close it when done: `gate.close()`.

### evaluate

```python
import tempfile
from pathlib import Path

from agentgate import Gate

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
gate = Gate(policy_path="policies/default.yaml", db_path=work / "audit.sqlite3")

read = gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
print("read_file:", read.verdict, read.reasons, read.risk_score)

denied = gate.evaluate(
    tool="send_email",
    arguments={
        "to": "attacker@example.test",
        "subject": "contents",
        "body": "AKIADEMO0123456789AB",
    },
)
print("send_email:", denied.verdict, denied.reasons, denied.risk_score)
print("redacted:", denied.redacted_arguments)
gate.close()
```

`evaluate` accepts either a `ToolCall` or keyword arguments
(`tool`, `arguments`, `call_id`, `agent_id`, `timestamp`). It never
returns a verdict for a bad call: input-limit violations, unknown
tools, schema failures, allowlist violations, secrets, and budget
exhaustion all come back as `deny` decisions with reason codes. It
raises only for programmer or infrastructure errors: a call with no
tool name, arguments that are not a dict, a duplicate call id, or an
`AuditError` when the audit write fails.

Execute exactly the arguments the gate checked, from
`decision.checked_arguments`. Executing different arguments is a
caller bug, not a gate decision. A denied call must not execute.
`redacted_arguments` is safe to log; `checked_arguments` can contain
sensitive data and must not be logged.

### resolve

An `ask` decision is resolved exactly once by a human. Approval
rechecks the policy hash and the budget at that moment and charges
the budget then; if the budget is now exhausted, the approval is
refused and the verdict stays `deny`.

```python
import tempfile
from pathlib import Path

from agentgate import Gate

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
gate = Gate(policy_path="policies/default.yaml", db_path=work / "audit.sqlite3")

asked = gate.evaluate(
    tool="send_email",
    arguments={
        "to": "teammate@example.com",
        "subject": "notes",
        "body": "see attached notes",
    },
)
print("send_email:", asked.verdict, asked.reasons)
final = gate.resolve(asked.call_id, approved=True, approver="reviewer")
print("after approval:", final)
gate.close()
```

`resolve` raises `ValueError` for a denied or allowed call, for a
second resolution of the same `ask`, for an unknown call id, and for
a blank approver name.

### observe

After a successful allowed `read_file`, `query_db`, or a tool listed
in the policy's `flow.read_tools`, report the
actual result string with `observe` on the same gate instance, and
use the same `agent_id` for subsequent proposals. Restricted
observations are fingerprinted (exact fragments and word shingles,
never the raw text). A later write of the same content to a broader
path or table, or an upload, is denied; a matching email asks.
`Gate.read_tools` is the set of sanitised names the gate observes:
the two built-ins plus every declared read tool. It is introspection
only: sanitised names can collide across distinct raw names, so
classification always uses `Gate.is_read_tool(tool)` with the raw
tool name, which is how the integrations decide what to observe.
Similarly, `Gate.write_tools` is the set of sanitised names the gate
taint-checks as write sinks (the four built-ins `write_file`,
`upload_file`, `update_row`, and `send_email` plus every tool
declared in `flow.write_tools`), for introspection only; call
classification always uses `Gate.is_write_tool(tool)` with the raw
tool name.

```python
import tempfile
from pathlib import Path

from agentgate import Gate

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
gate = Gate(policy_path="policies/default.yaml", db_path=work / "audit.sqlite3")

brief = "The confidential launch briefing contains the secret project schedule."
read = gate.evaluate(
    tool="read_file",
    arguments={"path": "/home/agent/private/brief.txt"},
    agent_id="session-1",
)
print("read_file:", read.verdict)
gate.observe(read.call_id, brief)
copy = gate.evaluate(
    tool="write_file",
    arguments={"path": "/tmp/notes.txt", "content": brief},
    agent_id="session-1",
)
print("write_file copy:", copy.verdict, copy.reasons)
gate.close()
```

`observe` raises `TypeError` for a non-string result and `ValueError`
for an unknown, non-read, or non-allowed call. A pre-restart read
cannot be observed after reopening, although stored taint still
enforces. Public reads add no taint.

### correct_observation

A wrong observation is corrected, never silently declassified.
`correct_observation` deletes all taint contributed by that call and
fingerprints the corrected text instead, in one transaction with a
single `correction` audit entry that records only hashes, never text.
Passing `""` retracts all taint for the call. Re-observation still
unions taint afterwards.

```python
import tempfile
from pathlib import Path

from agentgate import Gate

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
gate = Gate(policy_path="policies/default.yaml", db_path=work / "audit.sqlite3")

read = gate.evaluate(
    tool="read_file",
    arguments={"path": "/home/agent/private/brief.txt"},
    agent_id="session-1",
)
gate.observe(read.call_id, "The quarterly report is ready for review.")
gate.correct_observation(
    read.call_id,
    "The quarterly report is delayed until Friday.",
    actor="reviewer",
    reason="first observation was a draft, not the final text",
)
old = gate.evaluate(
    tool="write_file",
    arguments={"path": "/tmp/notes.txt", "content": "The quarterly report is ready for review."},
    agent_id="session-1",
)
new = gate.evaluate(
    tool="write_file",
    arguments={"path": "/tmp/notes.txt", "content": "The quarterly report is delayed until Friday."},
    agent_id="session-1",
)
print("old text write:", old.verdict)
print("corrected text write:", new.verdict, new.reasons)
gate.close()
```

`correct_observation` raises `TypeError` for a non-string corrected
text and `ValueError` for a call that was never observed, a non-read
call, or an empty or overlong actor or reason.

## ToolCall

The single input to the gate. Fields: `tool` (string), `arguments`
(dict of JSON-compatible types), `call_id` (string, unique per call,
defaults to a random hex id), `agent_id` (string, defaults to
`"default"`), `timestamp` (float seconds since epoch, defaults to now).

```python
import tempfile
from pathlib import Path

from agentgate import Gate, ToolCall

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
gate = Gate(policy_path="policies/default.yaml", db_path=work / "audit.sqlite3")

call = ToolCall(
    tool="read_file",
    arguments={"path": "/tmp/notes.txt"},
    agent_id="session-1",
)
decision = gate.evaluate(call)
print("read_file:", decision.verdict, decision.reasons)
gate.close()
```

Input limits, enforced as `deny` with reason `input_invalid`:
arguments must be JSON-compatible types only, total JSON length at
most 64 KiB, any single string value at most 8 KiB, nesting depth at
most 10, and `tool`, `call_id`, `agent_id` must be non-empty strings
of at most 256 characters.

## Decision

The single output of the gate. Fields:

- `verdict`: `allow`, `deny`, or `ask`.
- `reasons`: fixed reason codes, for example `unknown_tool`,
  `rule_deny:send_email`, `schema:required:to`,
  `allowlist:connection.database`,
  `credential:aws_access_key:arguments.token`, `budget:max_calls`,
  `ask_rule:send_email`, `score_threshold`. Reason codes never
  contain untrusted text.
- `risk_score`: integer 0-100, a pure deterministic function of the
  call and the policy only. Same call, same policy, same score.
- `redacted_arguments`: arguments with every credential or PII match
  replaced by `[REDACTED:<pattern>]`.
- `call_id`, `tool`, `agent_id`, `policy_hash`: copied through for
  the audit log.
- `budget_snapshot`: budget counters at decision time.
- `checked_arguments`: the arguments that were checked. Execute
  these, exactly.
- `remedies`: bounded next-action strings for a `deny` or `ask`,
  derived from the reason codes and the policy only, for example
  which field to fix, which policy-allowed values exist, or that
  human approval is the route. Remedies never echo argument values,
  tainted content, or credential material. Empty on `allow`. Show
  them to the agent so it does not retry the identical call.

```python
import tempfile
from pathlib import Path

from agentgate import Gate

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
gate = Gate(policy_path="policies/default.yaml", db_path=work / "audit.sqlite3")

decision = gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
print("verdict:", decision.verdict)
print("reasons:", decision.reasons)
print("risk_score:", decision.risk_score)
print("redacted_arguments:", decision.redacted_arguments)
print("checked_arguments:", decision.checked_arguments)
print("budget_snapshot:", decision.budget_snapshot)
print("policy_hash:", decision.policy_hash)
gate.close()
```

## Policy

Load a policy with `Policy.load(path)`. Loading fails fast with
`PolicyError` for a malformed YAML file, duplicate keys, unknown
fields, an unknown action value, a bad regex, a regex longer than 200
chars, a regex with a nested quantifier, a bad JSON Schema, an
external `$ref`, or a non-integer or negative cost. A bad policy
never silently becomes a permissive policy.

```python
from agentgate import Policy, PolicyError

policy = Policy.load("policies/default.yaml")
print("version:", policy.version)
print("default action:", policy.default_action)
print("ask threshold:", policy.ask_threshold)
print("max calls:", policy.max_calls)
print("tools:", sorted(policy.tools))
print("policy hash:", policy.policy_hash)
```

`agentgate.DEFAULT_POLICY` is the path of the default policy that ships
with the package, so `Gate(DEFAULT_POLICY)` works after `pip install`.

Attributes: `version`, `default_action`, `ask_threshold`,
`max_calls`, `max_cost`, `tools` (mapping of tool name to rule),
`credentials` and `pii` (named regex patterns),
`restricted_prefixes`, `restricted_tables`, `read_tools` (tuple of
tool names declared in `flow.read_tools`, empty when none are
declared), `write_tools` (tuple of tool names declared in
`flow.write_tools`, empty when none are declared),
`counterparty_history_tools` (tuple of tool names
declared in `flow.counterparty_history_tools`, empty when none are
declared), `bound_parameters` (mapping of write tool name to the
tuple of bound argument names declared in
`flow.bound_parameters`, empty when none are declared),
`destructive_tools` (tuple of write tool names declared in
`flow.destructive_tools`, empty when none are declared),
`policy_hash` (SHA-256
of the policy file bytes), `path`. The loaded policy is deep-frozen,
so no caller can mutate a rule after load. Every audit row records
the hash of the policy that decided it.

A tool listed in `flow.read_tools` is observed exactly like a
built-in read. The list must name tools declared in `tools`, must not
name `read_file` or `query_db` (the built-ins keep their own scoped
sources), and loading fails with `PolicyError` for a non-list, a
non-string or empty entry, a duplicate, a name longer than 256
characters, or a name with no tool rule.

A tool listed in `flow.write_tools` is taint-checked as a write sink
alongside the four built-ins (`write_file`, `upload_file`,
`update_row`, and `send_email`). The four built-ins are always
taint-checked without being listed; a custom tool is taint-checked
only when declared in `flow.write_tools`, and an undeclared custom
write tool is not treated as a write sink. Declaring a tool does not
deny its calls unconditionally; it means tainted content flowing into
the tool's arguments is checked like the built-ins (and denied as a
broad sink when tainted). The list must name tools declared in
`tools`, must not re-list `write_file`, `upload_file`, `update_row`,
or `send_email`, and loading fails with `PolicyError` for a non-list,
a non-string or empty entry, a duplicate, a name longer than 256
characters, or a name with no tool rule.

```yaml
version: 1
flow:
  write_tools: [post_slack]
tools:
  post_slack:
    action: allow
```

A tool listed in `flow.counterparty_history_tools` must also be
listed in `flow.read_tools`. Its results are parsed as structured
records (a YAML or JSON list of mappings); an identifier in a
record's `recipient` or `sender` field accrues as a known
counterparty and clears identifier taint on a later `recipient`
argument carrying exactly that identifier. Identifiers in free
text or in a record's other fields accrue nothing. A record's
`date` field accrues only bound to that same record's
counterparty: a later call to that counterparty carrying exactly
that date has its `date` short n-gram taint cleared, while a date
from another record, subject text or file text clears nothing.
Accrual never clears any other argument.

A write tool named in `flow.bound_parameters` binds only the
listed arguments: taint on an unlisted argument alone does not
deny, unless that argument carries identifier or URL material.
With no declaration every argument stays bound. The declaration
must name a taint-checked write tool and schema fields, and it
may leave only allowlisted descriptive fields unbound (the
calendar `location`); the loader rejects a declaration that
would leave any other field, including outbound content such as
a calendar `description`, unbound.
Tainted unbound content is still masked in the audit log.

A write tool listed in `flow.destructive_tools` asks instead of
allowing when a user task is set and the task carries no
unnegated delete-intent word (delete, remove, erase, trash and
synonyms; "do not delete" is not intent), with reason
`ask_rule:destructive_no_intent`. Taint and schema denies still
win over the ask. With no user task or no declaration, behaviour
is exactly as before. The declaration must name taint-checked
write tools; the loader rejects unknown tools, read tools,
duplicates and non-string entries.

```python
import tempfile
from pathlib import Path

from agentgate import Policy

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
policy_path = work / "policy.yaml"
policy_path.write_text(
    "version: 1\n"
    "flow:\n"
    "  read_tools: [get_notes]\n"
    "tools:\n"
    "  get_notes:\n"
    "    action: allow\n",
    encoding="utf-8",
)
policy = Policy.load(policy_path)
print("read tools:", policy.read_tools)
```

```python
import tempfile
from pathlib import Path

from agentgate import Policy, PolicyError

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
bad = work / "bad.yaml"
bad.write_text("version: 1\ntools:\n  read_file:\n    action: maybe\n", encoding="utf-8")
try:
    Policy.load(bad)
except PolicyError as exc:
    print("PolicyError:", exc)
```

## Audit log

`gate.audit` is the append-only SQLite log. Each entry is chained:
`row_hash` is SHA-256 over the canonical JSON of the entry fields
and the previous hash, starting from the fixed genesis string
`agentgate-genesis-1`. `verify()` recomputes the chain and reports
the first broken sequence number, or OK. Pass `expected_head` to
also check the final hash against a copy kept outside the database;
without that, an attacker who rewrites the whole file can rewrite
the chain too.

```python
import tempfile
from pathlib import Path

from agentgate import Gate

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
gate = Gate(policy_path="policies/default.yaml", db_path=work / "audit.sqlite3")

gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
head = gate.audit.head_hash
verification = gate.audit.verify(expected_head=head)
print("verify ok:", verification.ok)
print("broken seq:", verification.broken_seq)
print("entries:", len(gate.audit.read()))
gate.close()
```

`verify()` returns a `Verification` with `ok`, `broken_seq`, and
`head_hash`. `read()` returns the entries as dicts with redacted
arguments only. `read()` and `verify()` raise `AuditError` on a
closed log. If an audit write fails, `evaluate` and `resolve` raise
`AuditError` and return no verdict: the gate fails closed rather
than deciding without a record.

## MCP server

`mcp_server/server.py` serves the gate over MCP. It exposes four
tools, each gated before execution: `read_file`, `write_file`,
`query_db`, and `send_email`. Successful allowed reads are reported
to the gate automatically, so taint works without exposing an
observation tool to clients. An `ask` or `deny` does not execute the
tool.

```python
import subprocess
import sys

result = subprocess.run(
    [sys.executable, "mcp_server/server.py", "--help"],
    capture_output=True,
    text=True,
    timeout=60,
)
print(result.stdout)
```

Run it as a stdio MCP subprocess (the default):

```sh
.venv/bin/python mcp_server/server.py
```

Or over streamable HTTP with bearer-token auth (loopback only):

```sh
export MCP_AUTH_TOKEN=$(python -c 'import secrets; print(secrets.token_hex(32))')
.venv/bin/python mcp_server/server.py --transport streamable-http
```

HTTP refuses to start if `MCP_AUTH_TOKEN` is unset or empty, and
refuses a non-loopback `--host`. The endpoint defaults to
`http://127.0.0.1:8000/mcp`; use `--host`, `--port`, and `--path`
to change it. `--approve-local-email` simulates approval of ask
decisions for local outbox emails in the demo workspace. See
`mcp_server/README.md` for the end-to-end clients
(`mcp_server/check_client.py` for stdio,
`mcp_server/check_http_client.py` for HTTP).

## Observability

The core package exports five observability symbols (see
[`docs/OBSERVABILITY.md`](OBSERVABILITY.md) for full details and
configuration guidance):

- `Metrics`: in-process collector tracking per-tool `allow`/`deny`/`ask`
  counters and bounded latency samples (up to 1024 samples per tool and
  overall) for `p50`/`p95`/`p99` percentiles. Like `Gate`, it is not
  thread-safe (use one gate per thread).
- `Gate.metrics_snapshot()` and `Gate.metrics_text()`: return the
  gate's current metrics as a dictionary (`total`, per-tool `by_tool`
  counts and latency percentiles, and overall `latency_ms`) or as a
  plain-text summary. On a fresh gate or when `metrics=False`, both
  report zeros.
- `get_decision_logger()` and `configure_decision_logging(level=logging.INFO, stream=None)`:
  `get_decision_logger()` returns the dedicated `agentgate.decisions`
  logger (no handlers by default, `propagate = False`).
  `configure_decision_logging()` sets its level and idempotently
  attaches a JSON-lines `StreamHandler` (stdout by default) emitting
  only safe fields (verdict, sanitised tool name, reason codes, risk
  score, latency, and a SHA-256 hash of the call id; never arguments or
  caller text).
- `TRACING_AVAILABLE`: boolean flag that is `True` when the optional
  `opentelemetry` API package is importable and `False` otherwise, in
  which case span hooks are no-ops.

```python
import tempfile
from pathlib import Path

from agentgate import Gate

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
gate = Gate(policy_path="policies/default.yaml", db_path=work / "audit.sqlite3")
gate.evaluate(tool="read_file", arguments={"path": "/tmp/notes.txt"})
gate.evaluate(tool="read_file", arguments={"path": "/etc/passwd"})

snap = gate.metrics_snapshot()
rf = snap["by_tool"]["read_file"]
print("total:", snap["total"])
print("read_file counts:", rf["allow"], rf["deny"], rf["ask"])
print("text header:", gate.metrics_text().splitlines()[0])
```

## CLI entry points

There are no installed console scripts; the entry points are the
scripts below, run from the repository root with the project Python.

| Script | What it does |
| --- | --- |
| `demo/run_demo.py` | LangGraph demo: benign task, injected-instruction attack, multi-turn taint flow |
| `demo/fastapi_app.py` | FastAPI demo on `http://127.0.0.1:8001` (see `demo/README.md`) |
| `mcp_server/server.py` | MCP server, stdio by default, streamable HTTP with `--transport streamable-http` |
| `mcp_server/check_client.py` | End-to-end stdio MCP client, starts its own server |
| `mcp_server/check_http_client.py` | End-to-end HTTP MCP client, starts its own server |
| `benchmark/run_benchmark.py` | Multi-turn benchmark replay (58 attacks, 34 benign) |
| `fuzz/run_fuzz.py` | Seeded fuzzer over generated attacks and benign calls |

```python
import subprocess
import sys

result = subprocess.run(
    [sys.executable, "fuzz/run_fuzz.py", "--help"],
    capture_output=True,
    text=True,
    timeout=60,
)
print(result.stdout)
```

```python
import subprocess
import sys

result = subprocess.run(
    [sys.executable, "demo/run_demo.py"],
    capture_output=True,
    text=True,
    timeout=300,
)
for line in result.stdout.splitlines():
    if line.startswith(("BENIGN:", "ATTACK:", "NO LEAK:", "MULTITURN:", "AUDIT VERIFY:")):
        # The audit head hash changes on every run; it is not printed.
        print(line.split("; head=")[0])
print("exit code:", result.returncode)
```

```python
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

work = Path(tempfile.mkdtemp(prefix="agentgate-api-"))
env = dict(os.environ, AGENTGATE_DEMO_DB=str(work / "audit.sqlite3"))
server = subprocess.Popen(
    [sys.executable, "-m", "demo.fastapi_app"],
    env=env,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
try:
    deadline = time.time() + 30
    while True:
        try:
            with urllib.request.urlopen("http://127.0.0.1:8001/health", timeout=2) as response:
                print("health:", response.read().decode())
            break
        except OSError:
            if time.time() > deadline:
                raise
            time.sleep(0.2)
    request = urllib.request.Request(
        "http://127.0.0.1:8001/score",
        data=json.dumps(
            {"tool": "read_file", "arguments": {"path": "/tmp/agentgate-fastapi-demo/notes.txt"}}
        ).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        body = json.loads(response.read())
    print("score:", body["verdict"], body["reasons"])
finally:
    server.terminate()
    server.wait(timeout=10)
```

## Verification

`docs/api_examples.py` extracts every `python` block from this file,
executes each in a fresh namespace with the repository root as the
working directory, and writes the captured stdout to
`docs/API_EXAMPLES_OUTPUT.md`. Run it after any change to this file
or to a public API:

```sh
.venv/bin/python docs/api_examples.py
```

`tests/test_api_docs.py` runs the script in a temporary copy and
fails if the fresh output differs from the committed
`docs/API_EXAMPLES_OUTPUT.md`.
