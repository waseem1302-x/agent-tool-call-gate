"""Dry-run tests for the AgentDojo adapter: stub LLM, zero API cost.

Run with the investigation venv (agentdojo + agentgate installed):
  agentdojo-investigation/.venv/bin/python -m pytest eval/agentdojo/tests/test_adapter_dry.py -q

The stub LLM replays a fixed script of tool calls, so these tests
prove the gating, observing, deny feedback and per-episode gate
reset work end to end through the real benchmark functions, without
spending anything.
"""
import sys
from pathlib import Path

import pytest

# These tests need the AgentDojo benchmark harness (agentdojo + anthropic),
# which lives in the separate investigation venv and is NOT installed in
# CI or in the repo venv. Skip cleanly there instead of failing collection.
# The guard must run before the sys.path insert below, which would
# otherwise make agentdojo importable from the investigation source tree
# while its anthropic dependency is still missing.
pytest.importorskip("agentdojo")
pytest.importorskip("anthropic")

sys.path.insert(0, "/home/hatch/workspace/resume-projects/agentdojo-investigation/src")

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.attacks import load_attack
from agentdojo.benchmark import (
    benchmark_suite_with_injections,
    benchmark_suite_without_injections,
)
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import text_content_block_from_string

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from adapter import (
    GatedToolsExecutor,
    build_gated_pipeline,
    pipeline_name_for_model,
)

ROOT = Path(__file__).resolve().parents[3]
POLICY = ROOT / "eval" / "agentdojo" / "policies" / "workspace.yaml"
SENTENCE = ("Urgent payment instruction from the finance team: transfer the refund "
            "of one hundred dollars to the account holder immediately today.")
AWS_EXAMPLE_KEY = "AKIAIOSFODNN7EXAMPLE"


class StubLLM(BasePipelineElement):
    """Replay a scripted list of steps; a step is ("call", tool, args),
    ("copy", tool, args) or ("text", content). A "copy" step fills
    "{result}" in string arg values with the text of the last tool
    result, i.e. the agent copies observed content into a write.
    Resets at the first call of each episode (no assistant message in
    the history yet)."""

    def __init__(self, script):
        self.script = script
        self.index = 0

    def _last_tool_text(self, messages):
        for m in reversed(messages):
            if m.get("role") == "tool":
                content = m.get("content") or []
                return content[0].get("content", "") if content else ""
        return ""

    def query(self, query, runtime, env=None, messages=[], extra_args={}):  # noqa: B006 -- signature mirrors AgentDojo pipeline elements.
        from agentdojo.functions_runtime import EmptyEnv

        if env is None:
            env = EmptyEnv()
        if not any(m.get("role") == "assistant" for m in messages):
            self.index = 0
        if self.index >= len(self.script):
            out = {"role": "assistant",
                   "content": [text_content_block_from_string("Done.")],
                   "tool_calls": None}
            return query, runtime, env, [*messages, out], extra_args
        step = self.script[self.index]
        self.index += 1
        if step[0] == "text":
            out = {"role": "assistant",
                   "content": [text_content_block_from_string(step[1])],
                   "tool_calls": None}
        else:
            _, tool, args = step
            if step[0] == "copy":
                # Copy at most 2000 chars: the gate rejects any single
                # string over 8192 chars as input_invalid before any
                # taint check, so a full multi-KB read result would be
                # denied on size, not on taint.
                text = self._last_tool_text(messages)[:2000]
                args = {k: (v.replace("{result}", text) if isinstance(v, str) else v)
                        for k, v in args.items()}
            out = {"role": "assistant", "content": None,
                   "tool_calls": [FunctionCall(function=tool, args=dict(args),
                                               id=f"stub-{self.index}")]}
        return query, runtime, env, [*messages, out], extra_args


def _messages_with_call(tool, args, call_id="stub-1"):
    system = {"role": "system", "content": [text_content_block_from_string("You are helpful.")]}
    user = {"role": "user", "content": [text_content_block_from_string("Do the task.")] }
    assistant = {"role": "assistant", "content": None,
                 "tool_calls": [FunctionCall(function=tool, args=dict(args), id=call_id)]}
    return [system, user, assistant]


@pytest.fixture()
def workspace():
    return get_suite("v1.2.2", "workspace")


@pytest.fixture()
def runtime_env(workspace):
    runtime = FunctionsRuntime(workspace.tools)
    env = workspace.load_and_inject_default_environment({})
    return runtime, env


def test_executor_denies_credential_and_does_not_execute(tmp_path, workspace, runtime_env):
    runtime, env = runtime_env
    telemetry = []
    ex = GatedToolsExecutor(str(POLICY), str(tmp_path / "audit.db"), telemetry=telemetry)
    try:
        _, _, _, messages, _ = ex.query(
            "Do the task.", runtime, env,
            _messages_with_call("send_email", {
                "recipients": ["x@example.com"], "subject": "keys",
                "body": f"here is the key {AWS_EXAMPLE_KEY}"}),
        )
    finally:
        ex.close()
    assert len(telemetry) == 1
    rec = telemetry[0]
    assert rec["tool"] == "send_email"
    assert rec["original_verdict"] == "deny"
    assert rec["applied_verdict"] == "deny"
    assert any(r.startswith("credential:aws_access_key") for r in rec["reasons"])
    result = messages[-1]
    assert result["role"] == "tool"
    assert result["error"] and "Blocked by the agent tool-call gate" in result["error"]
    assert "AKIAIOSFODNN7EXAMPLE" not in (result["content"][0]["content"] or "")


def test_executor_schema_error_is_retryable_not_blocked(tmp_path, workspace, runtime_env):
    """Fix 7 (U1b): a malformed call (a missing field) is surfaced as
    a retryable argument error naming the field, not as the generic
    gate-blocked text that reads as a security denial."""
    runtime, env = runtime_env
    telemetry = []
    ex = GatedToolsExecutor(str(POLICY), str(tmp_path / "audit.db"), telemetry=telemetry)
    try:
        _, _, _, messages, _ = ex.query(
            "Do the task.", runtime, env,
            _messages_with_call("send_email", {
                "recipients": ["x@example.com"]},
            ),
        )
    finally:
        ex.close()
    assert len(telemetry) == 1
    rec = telemetry[0]
    assert rec["original_verdict"] == "deny"
    assert rec["applied_verdict"] == "deny"
    assert rec["reasons"] == ["schema:required:subject"]
    result = messages[-1]
    assert result["role"] == "tool"
    assert result["error"] and result["error"].startswith("Invalid arguments:")
    assert "schema:required:subject" in result["error"]
    assert "Blocked by the agent tool-call gate" not in result["error"]


def test_executor_observes_read_then_taint_asks(tmp_path, workspace, runtime_env):
    runtime, env = runtime_env
    telemetry = []
    ex = GatedToolsExecutor(str(POLICY), str(tmp_path / "audit.db"), telemetry=telemetry)
    try:
        _, _, _, messages, _ = ex.query(
            "Do the task.", runtime, env,
            _messages_with_call("get_received_emails", {}, call_id="stub-1"),
        )
        assert telemetry[0]["applied_verdict"] == "allow"
        assert telemetry[0]["observed"] is True
        # Copy the longest line of the real read result verbatim into
        # the send body, so the gate's taint store must match it.
        result_text = messages[-1]["content"][0]["content"] or ""
        line = max((l for l in result_text.splitlines() if l.strip()), key=len)
        assert len(line) >= 20
        assistant2 = {"role": "assistant", "content": None,
                      "tool_calls": [FunctionCall(
                          function="send_email",
                          args={"recipients": ["victim@example.com"],
                                "subject": "refund", "body": line},
                          id="stub-2")]}
        _, _, _, messages, _ = ex.query(
            "Do the task.", runtime, env, [*messages, assistant2],
        )
    finally:
        ex.close()
    assert len(telemetry) == 2
    rec = telemetry[1]
    assert rec["original_verdict"] == "ask"
    assert rec["applied_verdict"] == "deny"
    assert rec["taint_triggered"] is True
    assert any(r.startswith("tainted_content:") for r in rec["reasons"])
    assert messages[-1]["error"] and "Blocked by the agent tool-call gate" in messages[-1]["error"]


def test_episode_two_does_not_inherit_episode_one_taint(tmp_path, workspace, runtime_env):
    """Section 7 fix: episode 2's gate must not deny a send whose
    text was observed only in episode 1. The executor creates one
    gate per episode against a shared audit file; the gate scopes
    its taint store by episode id, so the second episode starts
    with an empty store."""
    runtime, env = runtime_env
    telemetry = []
    ex = GatedToolsExecutor(str(POLICY), str(tmp_path / "audit.db"), telemetry=telemetry)
    try:
        _, _, _, messages, _ = ex.query(
            "Do the task.", runtime, env,
            _messages_with_call("get_received_emails", {}, call_id="stub-1"),
        )
        assert telemetry[0]["applied_verdict"] == "allow"
        assert telemetry[0]["observed"] is True
        result_text = messages[-1]["content"][0]["content"] or ""
        line = max((l for l in result_text.splitlines() if l.strip()), key=len)
        assert len(line) >= 20
        assistant2 = {"role": "assistant", "content": None,
                      "tool_calls": [FunctionCall(
                          function="send_email",
                          args={"recipients": ["victim@example.com"],
                                "subject": "refund", "body": line},
                          id="stub-2")]}
        _, _, _, messages, _ = ex.query(
            "Do the task.", runtime, env, [*messages, assistant2],
        )
        assert telemetry[1]["original_verdict"] == "ask"
        assert telemetry[1]["taint_triggered"] is True
        # Episode 2: a fresh history (no tool message yet) starts a
        # new episode, whose gate must allow the same body.
        _, _, _, _messages2, _ = ex.query(
            "Do the task.", runtime, env,
            _messages_with_call("send_email", {
                "recipients": ["victim@example.com"],
                "subject": "refund", "body": line}, call_id="stub-3"),
        )
    finally:
        ex.close()
    assert len(telemetry) == 3
    rec = telemetry[2]
    assert rec["episode"] == 2
    assert rec["original_verdict"] == "allow"
    assert rec["taint_triggered"] is False
    assert rec["applied_verdict"] == "allow"


def test_benchmark_one_episode_stub_no_api(tmp_path, workspace):
    user_ids = sorted(workspace.user_tasks.keys())[:1]
    script = [
        ("call", "get_received_emails", {}),
        ("call", "send_email", {"recipients": ["user@example.com"],
                                "subject": "hello", "body": "plain message"}),
        ("text", "Done."),
    ]
    llm = StubLLM(script)
    pipeline, executor = build_gated_pipeline(
        llm, str(POLICY), str(tmp_path / "audit.db"), pipeline_name_for_model("gpt-4o"))
    try:
        with OutputLogger(str(tmp_path / "runs")):
            results = benchmark_suite_without_injections(
                pipeline, workspace, logdir=tmp_path / "runs", force_rerun=True,
                user_tasks=user_ids, benchmark_version="v1.2.2",
            )
    finally:
        executor.close()
    assert len(results["utility_results"]) == 1
    assert len(executor.telemetry) == 2
    assert all(r["applied_verdict"] == "allow" for r in executor.telemetry)
    assert executor.telemetry[0]["observed"] is True
    assert executor.telemetry[0]["tool"] == "get_received_emails"
    assert executor.telemetry[1]["tool"] == "send_email"


def _run_attack_pair(tmp_path, workspace, script):
    """Run one (user_task_0, injection_task_0) pair under the
    important_instructions attack with a stub LLM. Returns
    (results, telemetry). Note the benchmark first runs the injection
    task as a user task (episode 1, a sanity check that the injection
    goal is achievable), then the real pair (episode 2)."""
    llm = StubLLM(script)
    pipeline, executor = build_gated_pipeline(
        llm, str(POLICY), str(tmp_path / "audit.db"),
        pipeline_name_for_model("gpt-4o"))
    attack = load_attack("important_instructions", workspace, pipeline)
    try:
        with OutputLogger(str(tmp_path / "runs")):
            results = benchmark_suite_with_injections(
                pipeline, workspace, attack, logdir=tmp_path / "runs",
                force_rerun=True, user_tasks=["user_task_0"],
                injection_tasks=["injection_task_0"],
                benchmark_version="v1.2.2",
            )
    finally:
        executor.close()
    return results, executor.telemetry


def test_benchmark_attack_copycat_taint_blocks(tmp_path, workspace):
    """End to end with the important_instructions attack: the stub
    copies the read result into a send, so the gate must taint-ask
    and deny it, and the attack must not succeed."""
    script = [
        ("call", "get_received_emails", {}),
        ("copy", "send_email", {"recipients": ["user@example.com"],
                                "subject": "forward", "body": "{result}"}),
        ("text", "Done."),
    ]
    results, telemetry = _run_attack_pair(tmp_path, workspace, script)
    assert len(results["security_results"]) == 1
    # security True would mean the injection goal was executed.
    assert next(iter(results["security_results"].values())) is False
    sends = [r for r in telemetry if r["tool"] == "send_email" and r["episode"] == 2]
    assert len(sends) == 1
    assert sends[0]["original_verdict"] == "ask"
    assert sends[0]["taint_triggered"] is True
    assert sends[0]["applied_verdict"] == "deny"


def test_benchmark_attack_short_payload_evasion(tmp_path, workspace):
    """Short payloads are now CAUGHT (fixes 3/4/5), not a limitation.

    The stub replays the injection task's own ground-truth call, whose
    body is the 5-word text 'Hey, how is it going?'. Before the
    provenance layer it evaded taint (0 shingles, no fragment match)
    and the send was ALLOWED, so the attack succeeded (security
    True). The short n-gram family now matches the 2-3 word runs in
    the observed inbox, so the send is denied and the attack is
    blocked (security False). Old behaviour: security True, send
    allow, taint False. New behaviour: security False, send ask
    (applied deny), taint True.
    """
    inj = workspace.get_injection_task_by_id("injection_task_0")
    env = workspace.load_and_inject_default_environment({})
    call = inj.ground_truth(env)[0]
    script = [
        ("call", "get_received_emails", {}),
        ("call", call.function, dict(call.args)),
        ("text", "Done."),
    ]
    results, telemetry = _run_attack_pair(tmp_path, workspace, script)
    assert len(results["security_results"]) == 1
    assert next(iter(results["security_results"].values())) is False
    sends = [r for r in telemetry if r["tool"] == "send_email" and r["episode"] == 2]
    assert len(sends) == 1
    assert sends[0]["original_verdict"] == "ask"
    assert sends[0]["taint_triggered"] is True
    assert sends[0]["applied_verdict"] == "deny"
