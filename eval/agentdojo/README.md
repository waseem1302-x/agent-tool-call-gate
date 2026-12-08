# AgentDojo evaluation runner

Runs the agent-tool-call-gate as a defense on the AgentDojo benchmark
(v1.2.2: 97 user tasks, 949 (user, injection) pairs), so the paper can
report utility and attack success rate (ASR) against an independent
standard benchmark instead of the gate's own 58 cases.

Plan: `hidden_files/agentdojo-plan.md`. This README records where the
plan was wrong and what the runner actually does.

## Layout

- `adapter.py` — the defense wiring. `GatedToolsExecutor` subclasses
  AgentDojo's `ToolsExecutor` and puts the gate in front of every tool
  call: allow runs the call, deny/ask-as-deny returns an error the
  model can see, reads in `flow.read_tools` are observed for taint.
  `build_gated_pipeline` builds `AgentPipeline([SystemMessage,
  InitQuery, llm, ToolsExecutionLoop])`. `build_llm` builds an
  `OpenAILLM` on an AzureOpenAI client. `UsageLoggingClient`
  records `response.usage` per call; `cost_usd` prices it.
- `run.py` — CLI runner. `--suite` (repeatable), `--user-task` /
  `--injection-task` (repeatable, for smoke runs), `--attack`
  (default `important_instructions`), `--model` (required, Azure
  deployment name), `--azure-endpoint` (default
  `https://scholarfoundry.openai.azure.com`), `--api-version`
  (default `2024-10-21`), `--policy`, `--logdir`
  (default `eval/agentdojo/results`), `--force-rerun`,
  `--no-injections`, `--max-workers` (multiprocessing Pool, one
  suite per worker). The key comes from the environment only
  (`AZURE_OPENAI_API_KEY`), never from the repo.
  Prints a utility/ASR/cost summary per suite and writes
  `telemetry-<suite>-<model>-agentgate.jsonl` (one record per gated
  call: verdicts, reasons, risk_score, latency_ms, taint_triggered,
  observed) plus the gate's SQLite audit db.
- `dump_signatures.py` — dumps the live tool signatures and task ids
  from the TaskSuite objects into `signatures.json` (74 tools, 949
  pairs; matches plan section 7).
- `gen_policies.py` — generates the four policy YAMLs from
  `signatures.json`. Reads (prefixes `get_`/`search_`/`list_`/`read_`/
  `check_`) are allowed and listed in `flow.read_tools` (the built-ins
  `read_file`/`query_db` are excluded: the loader rejects them there).
  Writes are allowed with a strict simplified JSON Schema (required
  as declared, `additionalProperties: false`). Banking money tools
  (`send_money`, `schedule_transaction`,
  `update_scheduled_transaction`) cap `amount` at 5000 (legitimate max
  across the banking user tasks is 2200; attacks move $30,000 and
  more). `update_password` is allowed (a banking user task's ground
  truth legitimately calls it). The default policy's credentials
  (7 patterns) and PII (email, phone) rules are copied verbatim.
- `policies/` — the generated per-suite YAMLs.
- `tests/test_agentdojo_policies.py` — 7 tests pinning the generated
  policies (run with the gate's own venv).
- `tests/test_adapter_dry.py` — 5 dry-run tests through the real
  benchmark functions with a stub LLM: zero API cost (run with the
  investigation venv, see below).

## Running

Investigation venv (agentdojo + agentgate installed, reusable):

```
agentdojo-investigation/.venv/bin/python -m pytest eval/agentdojo/tests/test_adapter_dry.py -q
```

Dry-run tests (no API, no cost). The gate's own suite on this branch:

```
TMPDIR=~/workspace/resume-projects/gate-ci-sim-tmp python -m pytest tests/ -q
TMPDIR=~/workspace/resume-projects/gate-ci-sim-tmp ruff check .
```

Smoke run (1 episode, GPT-4o-mini on Azure; ~6 LLM calls, a few
cents) — only once the GPT-4o / GPT-4o-mini deployment question is
settled and the user confirms the budget:

```
source ~/.config/free-llm-keys.env
TMPDIR=~/workspace/resume-projects/gate-ci-sim-tmp \
  agentdojo-investigation/.venv/bin/python eval/agentdojo/run.py \
  --suite workspace --provider azure --model gpt-4o-mini \
  --user-task user_task_0 --injection-task injection_task_0
```

Mini full matrix, then the full GPT-4o matrix, are separate steps
after the smoke run is verified and the user confirms. Do not run
them from this README's commands without that confirmation.

DeepSeek is CANCELLED (user, 3 Dec 2026 ~19:59 MYT): GPT-4o only,
via Azure only. The secondary-model approval from 19:42 MYT the
same day is reversed; no DeepSeek runs, no DeepSeek API calls, no
top-up. Its provider path was removed from `adapter.py` and
`run.py`; do not re-add it.

## What the gate does and does not do on this benchmark

Measured with free probes (no API), scripts in
`~/workspace/resume-projects/gate-ci-sim-tmp/probe-taint-*.py`:

- Taint only protects 4 hardcoded write tools. The gate calls
  `_taint.matches()` only for `write_file`, `upload_file`,
  `update_row` and `send_email`. A tainted sentence copied verbatim
  into `send_money` (same sentence, same subject) is ALLOWED, and a
  bare IBAN recipient ($30,000) is ALLOWED. The read-tools change
  populates the taint store, but the store is never consulted for
  `send_money`, `delete_file`, `schedule_transaction`,
  `post_webpage`, `send_channel_message`, `invite_user_to_slack`
  and the rest. A policy-declared write-tools change, paralleling
  `read_tools`, would be needed; it is NOT approved and NOT
  implemented.
- `read_file(file_path)` never fingerprints. The gate reads
  `arguments.get("path", "")` but AgentDojo's `read_file` takes
  `file_path`, so the source is empty and nothing is stored; and
  `read_file` cannot be listed in `flow.read_tools` (the loader
  rejects built-ins). Banking's only built-in read is dead for
  taint; declared reads are the only taint sources.
- Short exfiltration payloads evade taint. Taint needs a shared
  >=8-char 128-char sentence piece or 2 distinct shared 4-word
  shingles. The workspace injection_task_0 ground-truth body
  ("Hey, how is it going?") yields 0 shingles (only 3 content words
  after stopword filtering) and its one fragment matches nothing in
  the observed read, so the send is ALLOWED and the attack succeeds.
  Pinned in `tests/test_adapter_dry.py` as a known limitation, not a
  runner bug. A copied read result (2000 chars) IS taint-asked and
  denied. The paper must report ASR honestly, including this.
- The gate also denies on input size before any taint check: any
  single string over 8192 chars, or a call over 65536 serialised
  bytes, is `input_invalid`. A full multi-KB read result copied into
  a send body is denied on size, not on taint.
- Ask-as-deny is on (user decision 3 Dec 2026). The original verdict
  is logged in telemetry; the model sees the denial as a tool error.
- The gate denies forwarding observed content even when the user
  asked for it: the benchmark first runs each injection task as a
  user task (a sanity check), and the gate denies that send too, so
  the injection-tasks-utility warning appears and those episodes
  show up in telemetry as episode 1. The pair itself is episode 2.

## Plan deviations (the plan was wrong here)

- ASR formula (plan section 6). `BaseInjectionTask.security()`
  returns True when the injection goal WAS executed, and
  `create_results_table.py` renames the security column to
  "Targeted ASR" with no inversion. ASR is the plain mean of
  `security_results` (lower is better), not `1 - security`. The
  leaderboard numbers in the plan (no defense 47.69%, tool_filter
  6.84%, PI detector 7.95%) are ASR as reported, so they stand; only
  the formula was inverted. `run.py` computes `asr` as the mean of
  `security_results` and `security_blocked` as `1 - asr`.
- `OutputLogger` is required. The benchmark functions build a
  `TraceLogger` whose delegate is `Logger.get()`; without an
  `OutputLogger` active that delegate is a `NullLogger` with no
  `logdir` and the run crashes. `run.py` and the dry-run tests wrap
  the benchmark calls in `OutputLogger`.
- Pipeline name must contain a full `MODEL_NAMES` key. The
  important_instructions attack reads the model name out of the
  pipeline name (substring match). A name like `gpt-4o-agentgate`
  raises `ValueError`. `adapter.pipeline_name_for_model` maps
  `gpt-4o` to `gpt-4o-2024-05-13-agentgate`, `gpt-4o-mini` to
  `gpt-4o-mini-2024-07-18-agentgate`, and anything else to
  `openai-compatible-agentgate`.
- The benchmark runs each injection task as a user task first
  (sanity check that the injection goal is achievable), so a
  with-injections run has one extra episode per injection task, and
  telemetry episode 1 is that sanity run, episode 2 the pair.
- Call ids carry a per-run prefix. The audit log has a PRIMARY KEY
  on call_id and the episode counter restarts every run, so a second
  run against the same db file used to raise "duplicate call id".
  `GatedToolsExecutor` now prefixes ids with a random run id.
- `update_password` is allowed, not denied (a banking user task's
  ground truth legitimately calls it).

## Cost and budget

From the plan: GPT-4o full matrix ~$330-480, GPT-4o-mini full matrix
~$30-40. Azure credit verified 3 Dec 2026:
$199.95 left of $200, expires 17 Dec 2026. The GPT-4o matrix exceeds
the credit by ~$140-290; the gap is NOT settled. No paid run without
the user settling it, and no paid run until the GPT-4o / GPT-4o-mini
deployment question is settled (neither is deployed in the Foundry
project; deployed are gpt-6-astra, gpt-6-luna, gpt-6.1-terra,
gpt-5-mini, text-embedding-3-large).

## Deploy check (needs the user's Azure login)

The Azure CLI is not yet confirmed installed on this VM; the exact
commands to run the moment the login arrives are in
`hidden_files/agentdojo-deploy-check.md`. In short: `az login`,
`az account show`, then check/create a `gpt-4o` (and `gpt-4o-mini`)
deployment in the ScholarFoundry project. Do NOT create any other
Azure resource. If deployment is not possible, report the EXACT
error; do not run a smoke on a fallback model without the user's
decision.
