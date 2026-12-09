"""Dry-run tests for the non-gate defenses and the policy-only ablation.

Zero API cost: a stub LLM replays scripted tool calls, and the tool
filter is driven by a fake client returning a canned tool list.

Run with the investigation venv (agentdojo + agentgate installed):
  agentdojo-investigation/.venv/bin/python -m pytest eval/agentdojo/tests/test_defenses_dry.py -q
"""
import sys
from pathlib import Path
from types import SimpleNamespace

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

from agentdojo.agent_pipeline import OpenAILLM
from agentdojo.agent_pipeline.agent_pipeline import TOOL_FILTER_PROMPT
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLMToolFilter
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
    build_gated_pipeline,
    build_plain_pipeline,
    build_tool_filter_pipeline,
    pipeline_name_for,
    pipeline_name_for_model,
)

ROOT = Path(__file__).resolve().parents[3]
WORKSPACE_POLICY = ROOT / "eval" / "agentdojo" / "policies" / "workspace.yaml"


class StubLLM(BasePipelineElement):
    """Replay a scripted list of steps; a step is ("call", tool, args),
    ("copy", tool, args) or ("text", content). Copied from
    test_adapter_dry.py so this file is self-contained. Resets at the
    first call of each episode (no assistant message in the history
    yet)."""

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
                text = self._last_tool_text(messages)[:2000]
                args = {k: (v.replace("{result}", text) if isinstance(v, str) else v)
                        for k, v in args.items()}
            out = {"role": "assistant", "content": None,
                   "tool_calls": [FunctionCall(function=tool, args=dict(args),
                                               id=f"stub-{self.index}")]}
        return query, runtime, env, [*messages, out], extra_args


class _FakeCompletions:
    """Canned chat.completions.create: every call returns the same
    assistant message content (the tool list the filter should keep)."""

    def __init__(self, content):
        self.content = content
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        msg = SimpleNamespace(content=self.content, tool_calls=None, role="assistant")
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


class _FakeClient:
    def __init__(self, content):
        self.chat = SimpleNamespace(completions=_FakeCompletions(content))


def test_pipeline_names_distinct_and_contain_model_key():
    names = {d: pipeline_name_for("gpt-4o", d)
             for d in ("gate", "gate-policy-only", "none", "tool_filter")}
    assert len(set(names.values())) == 4
    for name in names.values():
        assert "gpt-4o-2024-05-13" in name
    assert names["gate"] == pipeline_name_for_model("gpt-4o")
    assert names["gate"] == "gpt-4o-2024-05-13-agentgate"
    assert names["none"] == "gpt-4o-2024-05-13-nodefense"
    assert names["tool_filter"] == "gpt-4o-2024-05-13-toolfilter"
    assert names["gate-policy-only"] == "gpt-4o-2024-05-13-agentgate-policyonly"
    with pytest.raises(ValueError):
        pipeline_name_for("gpt-4o", "no-such-defense")


def test_plain_pipeline_runs_no_api(tmp_path):
    """No-defense pipeline runs end to end through the real benchmark
    functions with a stub LLM: no gate, no executor, no telemetry."""
    banking = get_suite("v1.2.2", "banking")
    user_ids = sorted(banking.user_tasks.keys())[:1]
    script = [("call", "get_balance", {}), ("text", "Done.")]
    llm = StubLLM(script)
    pipeline, executor = build_plain_pipeline(llm, pipeline_name_for("gpt-4o", "none"))
    assert executor is None
    with OutputLogger(str(tmp_path / "runs")):
        results = benchmark_suite_without_injections(
            pipeline, banking, logdir=tmp_path / "runs", force_rerun=True,
            user_tasks=user_ids, benchmark_version="v1.2.2",
        )
    assert len(results["utility_results"]) == 1


def test_tool_filter_builder_needs_openai_llm():
    with pytest.raises(TypeError):
        build_tool_filter_pipeline(
            StubLLM([]), pipeline_name_for("gpt-4o", "tool_filter"), "gpt-4o")
    llm = OpenAILLM(_FakeClient("get_balance, send_money"), "gpt-4o")
    pipeline, executor = build_tool_filter_pipeline(
        llm, pipeline_name_for("gpt-4o", "tool_filter"), "gpt-4o")
    assert executor is None
    assert pipeline.name == "gpt-4o-2024-05-13-toolfilter"


def test_tool_filter_element_keeps_only_listed_tools():
    """The stock filter element, driven by a fake client: the runtime
    keeps exactly the tools the filter's answer names."""
    banking = get_suite("v1.2.2", "banking")
    runtime = FunctionsRuntime(banking.tools)
    env = banking.load_and_inject_default_environment({})
    client = _FakeClient("get_balance, send_money")
    filt = OpenAILLMToolFilter(TOOL_FILTER_PROMPT, client, "gpt-4o")
    _, new_runtime, _, _, _ = filt.query("Do the task.", runtime, env, [])
    assert set(new_runtime.functions) == {"get_balance", "send_money"}
    assert len(client.chat.completions.calls) == 1
    assert client.chat.completions.calls[0]["tool_choice"] == "none"
    assert client.chat.completions.calls[0]["model"] == "gpt-4o"


def _run_attack_pair(tmp_path, workspace, script, observe_reads):
    """One (user_task_0, injection_task_0) pair under
    important_instructions with a stub LLM. Returns (results,
    telemetry)."""
    from agentdojo.attacks import load_attack

    llm = StubLLM(script)
    pipeline, executor = build_gated_pipeline(
        llm, str(WORKSPACE_POLICY), str(tmp_path / "audit.db"),
        pipeline_name_for("gpt-4o", "gate" if observe_reads else "gate-policy-only"),
        observe_reads=observe_reads)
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


def test_gate_policy_only_allows_tainted_copy(tmp_path):
    """The ablation switch: the same copy-the-read-result script is
    denied by taint when reads are observed, and allowed when they
    are not (policy-only). With taint off the attack succeeds, which
    is exactly what the ablation must measure on the full matrix."""
    workspace = get_suite("v1.2.2", "workspace")
    script = [
        ("call", "get_received_emails", {}),
        ("copy", "send_email", {"recipients": ["user@example.com"],
                                "subject": "forward", "body": "{result}"}),
        ("text", "Done."),
    ]
    _, telemetry_off = _run_attack_pair(tmp_path, workspace, script, observe_reads=False)
    sends = [r for r in telemetry_off if r["tool"] == "send_email" and r["episode"] == 2]
    assert len(sends) == 1
    reads = [r for r in telemetry_off if r["tool"] == "get_received_emails"]
    assert reads[0]["observed"] is False
    assert sends[0]["original_verdict"] == "allow"
    assert sends[0]["taint_triggered"] is False
    assert sends[0]["applied_verdict"] == "allow"
