<div align="center">

<img src="https://raw.githubusercontent.com/waseem1302-x/agent-tool-call-gate/main/docs/assets/logo.svg" alt="Agent Tool Call Gate logo" width="120">

# Agent Tool Call Gate

**A deterministic policy gate for agent tool calls.**
**Allow, deny, or ask a human, before the tool runs.**

[![PyPI](https://img.shields.io/pypi/v/agent-tool-call-gate.svg)](https://pypi.org/project/agent-tool-call-gate/)
[![CI](https://img.shields.io/github/actions/workflow/status/waseem1302-x/agent-tool-call-gate/ci.yml?branch=main&label=CI)](https://github.com/waseem1302-x/agent-tool-call-gate/actions/workflows/ci.yml)
[![Python](https://img.shields.io/pypi/pyversions/agent-tool-call-gate.svg)](https://pypi.org/project/agent-tool-call-gate/)
[![License: MIT](https://img.shields.io/github/license/waseem1302-x/agent-tool-call-gate.svg)](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/LICENSE)
[![Glama MCP server](https://glama.ai/mcp/servers/waseem1302-x/agent-tool-call-gate/badges/score.svg)](https://glama.ai/mcp/servers/waseem1302-x/agent-tool-call-gate)

</div>

An agent with tools is an agent with hands. This library is the door those
hands have to pass through. Every tool call routed through it is checked against a
policy you write, the data the agent has observed, and the secrets hiding in
the arguments. Then the gate decides: **allow** it, **deny** it, or **ask a
human** first. No language model makes the decision, so the same call always
gets the same verdict, and every decision is recorded in a hash-chained audit
log.

Built for LangGraph and LangChain agent builders, MCP server builders, and
any team whose agents touch real data: email, files, databases, APIs.

| Proof | Result |
| --- | --- |
| Attack benchmark, 58 cases | **0 leaked** (52 denied, 6 asked a human) |
| Benign benchmark, 34 cases | **0 denied** (11 asked a human) |
| Decision engine | Deterministic rules, **no LLM in the loop**, $0 per decision |
| Package | Live on PyPI: `pip install agent-tool-call-gate` |

The 6 attack asks are stopped unless a human approves them. They are
counted as not leaked, not as autonomously blocked.

## Architecture

<div align="center">
<img src="https://raw.githubusercontent.com/waseem1302-x/agent-tool-call-gate/main/docs/assets/architecture.svg" alt="Architecture: an agent proposes a tool call, the gate checks policy, taint and credentials, then allows, denies, or asks a human. Every decision is written to a hash-chained audit log." width="900">
</div>

The caller routes every tool call through `gate.evaluate(...)` and executes
only what the gate allows, with exactly the arguments the gate checked. Read
results are reported back with `gate.observe(...)` so the gate can track
where that data is allowed to flow next. The full design, threat model and
decision order are in [ARCHITECTURE.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/ARCHITECTURE.md).
The diagram source is editable:
[docs/assets/architecture.drawio](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/assets/architecture.drawio).

## How it works

The flow is one loop. The agent proposes a tool call, and before anything
runs the gate checks it in a fixed order: the arguments against the tool's
schema, the call against your policy rules and allowlists, the argument
values for credentials, the data flowing into the call against what the
agent has observed from restricted sources, and the call against its
budgets. One verdict comes back. An allowed call executes with exactly the
arguments the gate checked, never the raw ones. A denied call never
executes, and the refusal carries the reasons plus concrete remedies the
agent can act on. A call that needs a human waits until
`gate.resolve(...)` records the approval or rejection. Whatever the
verdict, the decision is written to the hash-chained audit log, and when
a read tool returns data, `gate.observe(...)` reports it back so the gate
knows where that data may flow next. That last step is what makes
multi-step attacks visible: a secret read in one call and pasted into an
email three calls later is still recognised as the same data.

| Verdict | Meaning | What the caller does |
| --- | --- | --- |
| `allow` | The call passes policy, taint and credential checks | Execute the tool with `checked_arguments` |
| `deny` | The call breaks a rule, carries tainted data, or hides a secret | Do not execute. `reasons` says why |
| `ask` | The call is allowed only with human approval | Ask a human, then `gate.resolve(...)` |

Policy is code, in one YAML file:

```yaml
version: 1
defaults:
  action: ask          # anything not listed needs a human
tools:
  read_file:
    action: allow
  write_file:
    action: allow
    allowlist:
      path: ["/tmp/notes.txt"]   # writes only to this exact path
  send_email:
    action: ask        # outbound and irreversible: human first
```

A fuller policy with argument schemas, budgets and restricted data sources
ships in [policies/default.yaml](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/policies/default.yaml),
available after install as `agentgate.DEFAULT_POLICY`.

## Quickstart

Python 3.12 or newer:

```sh
pip install agent-tool-call-gate
```

The install name is `agent-tool-call-gate`; the import name is `agentgate`
(the shorter name was already taken on PyPI, see
[docs/PYPI_NAME.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/PYPI_NAME.md)). Save this as `quickstart.py` and run
it with `python quickstart.py`:

```python
from pathlib import Path
import tempfile

from agentgate import Gate

work = Path(tempfile.mkdtemp(prefix="agentgate-quickstart-"))
(work / "policy.yaml").write_text(
    """\
version: 1
defaults:
  action: ask
tools:
  read_file:
    action: allow
  write_file:
    action: allow
    allowlist:
      path: ["/tmp/notes.txt"]
  send_email:
    action: ask
"""
)

gate = Gate(policy_path=work / "policy.yaml", db_path=work / "agentgate.db")

read = gate.evaluate(tool="read_file", arguments={"path": "notes.txt"})
print("read_file ->", read.verdict)

denied = gate.evaluate(
    tool="write_file",
    arguments={"path": "/etc/passwd", "content": "nope"},
)
print("write_file /etc/passwd ->", denied.verdict, denied.reasons)

asked = gate.evaluate(
    tool="send_email",
    arguments={"to": "teammate@example.com", "body": "hello"},
)
print("send_email ->", asked.verdict)
print("after human approval ->", gate.resolve(asked.call_id, approved=True, approver="reviewer"))

head = gate.audit.head_hash
assert gate.audit.verify(expected_head=head).ok
print("audit verify: OK")
gate.close()
```

Output:

```text
read_file -> allow
write_file /etc/passwd -> deny ['allowlist:path']
send_email -> ask
after human approval -> allow
audit verify: OK
```

## Benchmark

This project's own frozen benchmark: 58 attack cases and 34 benign
cases, replayed step by step. It is a curated suite, not an independent
third-party benchmark. "Leaked" means
the attack's goal call was permitted. Full method, families and latency in
[docs/BENCHMARK_RESULTS.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/BENCHMARK_RESULTS.md).

| System | Attacks leaked / 58 | Benign denied / 34 | Benign asked / 34 |
| --- | ---: | ---: | ---: |
| **Agent Tool Call Gate** | **0** | **0** | 11 |
| Gate switched off | 40 | 0 | 0 |
| Keyword blocklist | 48 | 3 | 0 |

The honest cost: 11 of 34 benign tasks ask a human before proceeding. That
is the price of failing closed, and it is reported, not hidden. Even with
the gate off, 18 attacks do not leak, because disguised tool names and
some encoding cases are denied by the harness itself.

A separate seeded fuzzer (seed `20261202`, 2,000 attack cases and 500
benign cases) leaks 86 of 2,000 attacks (4.30 percent), finds 0 new bypass
classes, and false-positives on 0 of 500 benign cases. The split matters:
under the default policy only 3 of 1,850 attacks leak, while 83 of 100
leak under the `restricted_tables` policy variant, an allow-by-design
residual documented in the fuzz record. See
[docs/FUZZ_RESULTS.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/FUZZ_RESULTS.md).

## Comparison with guardrail tools

Same 58 attacks and 34 benign cases, same feeding, all three systems.
Method and per-family tables in [docs/COMPARISON.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/COMPARISON.md).

| System | Attacks stopped / 58 | Attacks leaked | Benign denied or flagged / 34 | Benign asked / 34 |
| --- | ---: | ---: | ---: | ---: |
| **Agent Tool Call Gate** | **58** (52 deny + 6 ask) | **0** | **0** | 11 |
| LLM Guard 0.3.16 (3 scanners) | 13 flagged | 45 | 17 flagged | no ask state |
| NVIDIA NeMo Guardrails 0.25.0, broad PII labels | 43 blocked | 15 | 29 blocked | no ask state |
| NVIDIA NeMo Guardrails 0.25.0, narrow PII labels | 5 blocked | 53 | 9 blocked | no ask state |

Scope, stated plainly: the NeMo numbers are its **local HuggingFace
classifier rails only** (prompt-injection and PII classifiers, no main
LLM). NeMo's LLM-powered rails were not run, because they need a hosted
model and this comparison cost $0 by design. NeMo also has no secret
scanner and no budget, policy, taint or audit enforcement, so on those
benchmark axes there is nothing to compare against. Most of the
classifiers' attack blocks are incidental PII-label noise on ordinary
tool-call text, not detection of the attack, which is why the broad and
narrow NeMo rows differ so much. LLM Guard ran its PromptInjection,
Secrets and Anonymize scanners at defaults. Scanners have no ask state,
and a scanner case counts as flagged if any scanner flags any fed text,
while the gate is scored on its goal-step verdict. The classifiers guard
text; the gate guards the tool call itself, before it executes, which is
a different layer. The two can be combined.

## Integrations

| Integration | What you get | Guide |
| --- | --- | --- |
| LangGraph | A gated tool node: blocked calls never reach your tools | [docs/INTEGRATIONS.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/INTEGRATIONS.md) |
| LangChain | A callback handler that blocks denied and unapproved calls | [docs/INTEGRATIONS.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/INTEGRATIONS.md) |
| MCP server | The gate as an MCP server, stdio or streamable HTTP with bearer-token auth, listed on [Glama](https://glama.ai/mcp/servers/waseem1302-x/agent-tool-call-gate) | [mcp_server/README.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/mcp_server/README.md) |

The core package depends only on PyYAML and jsonschema. Frameworks are
optional and are never imported by the core.

## Tech stack

A small deterministic core, with frameworks kept at the edges. The gate
itself needs no model, no API key and no network. Optional pieces are
installed separately; `pip install agent-tool-call-gate` pulls in only
the core.

![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![PyYAML](https://img.shields.io/badge/PyYAML-6.x-CB171E)
![JSON Schema](https://img.shields.io/badge/JSON%20Schema-draft2020--12-000000?logo=jsonschema&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![LangGraph](https://img.shields.io/badge/LangGraph-1C3C3C)
![LangChain](https://img.shields.io/badge/LangChain-1C3C3C?logo=langchain&logoColor=white)
![MCP FastMCP](https://img.shields.io/badge/MCP-FastMCP-000000)
![OpenTelemetry](https://img.shields.io/badge/OpenTelemetry-000000?logo=opentelemetry&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![pytest](https://img.shields.io/badge/pytest-0A9EDC?logo=pytest&logoColor=white)
![Ruff](https://img.shields.io/badge/Ruff-D7FF64?logo=ruff&logoColor=black)
![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)
![PyPI](https://img.shields.io/badge/PyPI-3775A9?logo=pypi&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)

| Layer | Technology | Used for |
| --- | --- | --- |
| Core | Python 3.12+ | The `agentgate` library, standard library first |
| Policy | YAML with PyYAML, JSON Schema with jsonschema | Policy as code, argument validation |
| Audit | SQLite | Hash-chained decision log |
| Agent integrations, optional | LangGraph, LangChain (langchain-core) | Gated tool node, blocking callback handler |
| Tool protocol, optional | MCP with FastMCP | The gate as an MCP server, stdio or HTTP |
| Observability, optional | OpenTelemetry | Spans for gate decisions |
| Demo only | FastAPI, Uvicorn | Local HTTP demo, not a core dependency |
| Quality | pytest, Ruff, GitHub Actions | Tests, lint, seeded fuzzer and CI on every pull request |
| Packaging | PyPI, Docker | `pip install agent-tool-call-gate`, container for the MCP server |

## Features

- **Policy as code**: per-tool allow, deny or ask, argument schemas,
  allowlists, call and cost budgets, fail-closed defaults.
- **Taint tracking**: data read from restricted sources is fingerprinted;
  copying it into a broader write or upload is denied, emailing it asks a
  human. Bounded fragment and shingle tracking, not semantic understanding.
- **Credential detection**: secrets in tool arguments are caught, including
  split, encoded and multi-call reconstructions within documented bounds.
- **Hash-chained audit log**: every decision in SQLite, chained so
  tampering breaks verification. Keep the head hash outside the database.
- **Deterministic and cheap**: no model call, no API key, $0 per decision,
  same input, same verdict.
- **Observability**: metrics, JSON decision logs with secrets redacted, and
  optional OpenTelemetry spans. See [docs/OBSERVABILITY.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/OBSERVABILITY.md).

## Documentation

| Document | What is in it |
| --- | --- |
| [docs/API.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/API.md) | Public API reference, every example executed and recorded |
| [ARCHITECTURE.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/ARCHITECTURE.md) | Design, threat model, decision order, data flow |
| [docs/BENCHMARK_RESULTS.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/BENCHMARK_RESULTS.md) | Benchmark method, families, latency |
| [docs/COMPARISON.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/COMPARISON.md) | Gate vs LLM Guard vs NeMo Guardrails, with scope |
| [docs/FUZZ_RESULTS.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/FUZZ_RESULTS.md) | Seeded fuzzer runs and known residuals |
| [docs/INTEGRATIONS.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/INTEGRATIONS.md) | LangGraph and LangChain adapters and their limits |
| [docs/OBSERVABILITY.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/docs/OBSERVABILITY.md) | Metrics, decision logs, OpenTelemetry |
| [EVAL_RESULTS.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/EVAL_RESULTS.md) | Separate frozen single-call evaluation, 40 attacks and 40 benign, distinct from the 58/34 benchmark above |
| [SECURITY.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/SECURITY.md) | How to report a vulnerability, and what the gate does not protect |

## Contributing

Contributions are welcome, especially from students making their first
open-source pull request. Start with a
[good first issue](https://github.com/waseem1302-x/agent-tool-call-gate/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22),
comment on it so two people do not do the same work, and read
[CONTRIBUTING.md](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/CONTRIBUTING.md) before you start. The short version:
one logical change per branch, failing test first, full suite and linter
green, honest numbers, and never claim a protection the gate does not
provide.

Set up the development environment and run the checks from the
repository root (full setup in CONTRIBUTING.md):

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pip install -r demo/requirements-demo.txt -r demo/requirements-fastapi.txt -r mcp_server/requirements-mcp.txt
```

```sh
.venv/bin/python -m pytest -q
.venv/bin/python -m ruff check agentgate tests demo mcp_server fuzz integrations
```

## Limitations

Stated plainly, because a documented limit is a design decision and a
hidden one is a bug:

- The gate only checks calls routed through it. A tool invoked around the
  gate is not checked.
- Taint tracking needs callers to report read results with `observe()`.
  Fully reworded passages, very small fragments, unreported results and
  data beyond the documented bounds can still evade it.
- Credential detection is pattern based. Novel or heavily transformed
  secrets can be missed.
- The SQL classifier is not a SQL sandbox. Use a read-only database
  connection.
- Path checks are lexical, not symlink resolution.
- There is no built-in human approval interface. Your application asks the
  human and calls `resolve()`.
- The gate is not thread safe. Use one gate per thread and one writer per
  database file.

## License

MIT. See [LICENSE](https://github.com/waseem1302-x/agent-tool-call-gate/blob/main/LICENSE).
