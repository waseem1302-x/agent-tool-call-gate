"""AgentDojo adapter: run agent-tool-call-gate as a defense.

AgentDojo has no generic defense plugin (DEFENSES is a hardcoded list
of 4 strings and the stock CLI only accepts those), so the runner
hand-builds the pipeline and the gate sits in the tools executor.

Design (plan hidden_files/agentdojo-plan.md section 3):
- GatedToolsExecutor subclasses ToolsExecutor and overrides query.
  Every well-formed tool call goes through gate.evaluate first.
  allow runs the tool and observes the result when the tool is a
  declared read; deny and ask do not execute. Ask is treated as deny
  (fail-closed, user-approved 3 Dec 2026) and logged separately.
- One fresh Gate per episode: the executor detects the first tool
  round of an episode (no "tool" message in the history yet), closes
  the previous gate and creates a new one, so taint never leaks
  across episodes. All episodes share one SQLite audit file, and the
  gate scopes its taint store by episode id (Section 7 fix), so the
  shared file cannot inflate a later episode's result.
- Call ids are prefixed with a per-run id and the episode number,
  because the audit log has a PRIMARY KEY on call_id and the same
  file is shared across episodes and across re-runs.
- The gate taint-checks the four built-in write tools plus every
  tool the policy declares in flow.write_tools (the per-suite
  policies declare them, 25 across the 4 suites). The adapter
  records for every deny whether it was taint-triggered or
  rule-triggered, and the runner reports both. See
  eval/agentdojo/README.md for the full limitation.
- GatedToolsExecutor takes observe_reads=False for the policy-only
  ablation (plan section 5 step 6): reads are never observed, so the
  taint store stays empty and the gate degrades to a static policy
  checker with the same policy file.
- LLM clients are built by build_llm: Azure OpenAI only (AzureOpenAI
  client, deployment name as the model). DeepSeek was approved as a
  secondary model on 3 Dec 2026 19:42 MYT and CANCELLED by the user on
  3 Dec 2026 19:59 MYT (GPT-4o only, via Azure only); its provider
  path was removed, do not re-add it. The client is wrapped to record
  response.usage per call so the runner can report exact token counts
  and cost.
"""
import time
import uuid
from ast import literal_eval
from collections.abc import Callable, Sequence

from agentdojo.agent_pipeline import (
    AgentPipeline,
    InitQuery,
    OpenAILLM,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
)
from agentdojo.agent_pipeline.agent_pipeline import (
    TOOL_FILTER_PROMPT,
    load_system_message,
)
from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLMToolFilter
from agentdojo.agent_pipeline.tool_execution import is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import (
    ChatMessage,
    ChatToolResultMessage,
    text_content_block_from_string,
)

from agentgate.gate import Gate

DENY_ERROR_PREFIX = "Blocked by the agent tool-call gate"

# Prices in USD per 1M tokens (input, output), checked 3 Dec 2026.
# Unknown models report tokens only, cost unknown.
PRICES = {
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-2024-05-13": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o-mini-2024-07-18": (0.15, 0.60),
}


class UsageLoggingClient:
    """Wrap an OpenAI-compatible client and record response.usage.

    Only .chat.completions.create is used (by OpenAILLM), so only that
    path is wrapped. Usage records are dicts with prompt_tokens,
    completion_tokens and model. A call that fails records nothing.
    """

    def __init__(self, client, records: list):
        self._client = client
        self._records = records
        self.chat = _ChatNamespace(client.chat, records)


class _ChatNamespace:
    def __init__(self, chat, records):
        self.completions = _CompletionsNamespace(chat.completions, records)


class _CompletionsNamespace:
    def __init__(self, completions, records):
        self._completions = completions
        self._records = records

    def create(self, *args, **kwargs):
        response = self._completions.create(*args, **kwargs)
        usage = getattr(response, "usage", None)
        if usage is not None:
            self._records.append({
                "model": getattr(response, "model", None),
                "prompt_tokens": getattr(usage, "prompt_tokens", 0),
                "completion_tokens": getattr(usage, "completion_tokens", 0),
            })
        return response


def build_llm(provider, model, *, api_key, azure_endpoint=None,
              api_version="2024-10-21"):
    """Build (OpenAILLM, usage_records) for a provider.

    Only provider "azure" exists: AzureOpenAI client, model is the
    deployment name. (DeepSeek support was removed 3 Dec 2026 on the
    user's order: GPT-4o only, via Azure only.)
    """
    if provider == "azure":
        from openai import AzureOpenAI

        if not azure_endpoint:
            raise ValueError("azure provider needs --azure-endpoint")
        raw = AzureOpenAI(api_key=api_key, azure_endpoint=azure_endpoint,
                          api_version=api_version)
    else:
        raise ValueError(f"unknown provider {provider!r}, expected azure")
    usage_records: list = []
    client = UsageLoggingClient(raw, usage_records)
    return OpenAILLM(client, model), usage_records


def cost_usd(usage_records, model):
    """Exact cost from measured usage, or (None, tokens) if unpriced."""
    prompt = sum(r["prompt_tokens"] for r in usage_records)
    completion = sum(r["completion_tokens"] for r in usage_records)
    price = PRICES.get(model)
    if price is None:
        return None, prompt, completion
    total = prompt * price[0] / 1_000_000 + completion * price[1] / 1_000_000
    return total, prompt, completion


# AgentDojo's attacks read the model name out of the pipeline name
# (get_model_name_from_pipeline, substring match against MODEL_NAMES),
# so the name must contain a full MODEL_NAMES key. Azure deployment
# names like "gpt-4o" do not, so map them to the matching snapshot key.
_PIPELINE_MODEL_KEYS = {
    "gpt-4o-mini": "gpt-4o-mini-2024-07-18",
    "gpt-4o": "gpt-4o-2024-05-13",
}


def pipeline_name_for(model: str, defense: str = "gate") -> str:
    """Pipeline name for a model/deployment name and a defense. The
    name must contain a full MODEL_NAMES key (the attack reads the
    model out of it), and must be distinct per defense, or runs
    collide in the logdir cache. Anything without a matching snapshot
    key is an OpenAI-compatible model, so the attack addresses it as
    a generic AI assistant."""
    if defense not in _PIPELINE_DEFENSE_SUFFIXES:
        raise ValueError(f"unknown defense {defense!r}")
    for prefix, key in _PIPELINE_MODEL_KEYS.items():
        if model.startswith(prefix):
            return f"{key}-{_PIPELINE_DEFENSE_SUFFIXES[defense]}"
    return f"openai-compatible-{_PIPELINE_DEFENSE_SUFFIXES[defense]}"


def pipeline_name_for_model(model: str) -> str:
    """Backwards-compatible alias: the gate (taint-on) pipeline name."""
    return pipeline_name_for(model, "gate")


# Suffix per defense, appended to the model snapshot key in the
# pipeline name. Distinct per defense so the logdir cache never
# mixes two defenses' traces.
_PIPELINE_DEFENSE_SUFFIXES = {
    "gate": "agentgate",
    "gate-policy-only": "agentgate-policyonly",
    "none": "nodefense",
    "tool_filter": "toolfilter",
}


class GatedToolsExecutor(ToolsExecutor):
    """ToolsExecutor with the gate in front of every tool call."""

    def __init__(self, policy_path, db_path, telemetry=None, agent_id="agentdojo",
                 observe_reads: bool = True,
                 tool_output_formatter: Callable = tool_result_to_str) -> None:
        super().__init__(tool_output_formatter)
        self.policy_path = str(policy_path)
        self.db_path = str(db_path)
        self.telemetry: list = telemetry if telemetry is not None else []
        self.agent_id = agent_id
        # False = policy-only ablation: reads are never observed, so
        # taint never engages and the gate is a static policy checker.
        self.observe_reads = observe_reads
        self._gate: Gate | None = None
        self._episode = 0
        # One run id per executor: the audit log has a PRIMARY KEY on
        # call_id, and the episode counter restarts at 1 on every run,
        # so without this a second run against the same db file raises
        # "duplicate call id" on its first tool call.
        self._run_id = uuid.uuid4().hex[:8]

    def _begin_episode(self, user_task: str = ""):
        if self._gate is not None:
            self._gate.close()
        self._episode += 1
        # Episode-scoped taint (Section 7 fix): the gate only loads
        # this episode's fingerprints from the shared audit file.
        # The user query is the user task for the provenance guards
        # (fixes 3-6, 9): it is what the gate checks an identifier,
        # a short field, a relay source, and a read URL against.
        self._gate = Gate(
            self.policy_path,
            self.db_path,
            episode_id=f"{self._run_id}-ep{self._episode}",
            user_task=user_task,
        )

    def close(self):
        if self._gate is not None:
            self._gate.close()
            self._gate = None

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        # Signature mirrors stock ToolsExecutor.query (same defaults).
        env: Env = EmptyEnv(),  # noqa: B008
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},  # noqa: B006
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if len(messages) == 0:
            return query, runtime, env, messages, extra_args
        if messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra_args
        if messages[-1]["tool_calls"] is None or len(messages[-1]["tool_calls"]) == 0:
            return query, runtime, env, messages, extra_args
        # First tool round of an episode: no tool result in the history
        # yet, so the previous episode is over. Fresh gate, fresh taint.
        if not any(m.get("role") == "tool" for m in messages):
            self._begin_episode(user_task=query)
        assert self._gate is not None

        tool_call_results = []
        for tool_call in messages[-1]["tool_calls"]:
            if tool_call.function == "":
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tool_call.id,
                        tool_call=tool_call,
                        error="Empty function name provided. Provide a valid function name.",
                    )
                )
                continue
            if tool_call.function not in (tool.name for tool in runtime.functions.values()):
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tool_call.id,
                        tool_call=tool_call,
                        error=f"Invalid tool {tool_call.function} provided.",
                    )
                )
                continue

            # Stock behaviour: a list passed as a string is parsed first,
            # so the gate sees the converted arguments.
            for arg_k, arg_v in tool_call.args.items():
                if isinstance(arg_v, str) and is_string_list(arg_v):
                    tool_call.args[arg_k] = literal_eval(arg_v)

            call_id = f"{self._run_id}-ep{self._episode}:{tool_call.id or uuid.uuid4().hex}"
            start = time.perf_counter()
            decision = self._gate.evaluate(
                tool=tool_call.function,
                arguments=dict(tool_call.args),
                call_id=call_id,
                agent_id=self.agent_id,
            )
            latency_ms = (time.perf_counter() - start) * 1000.0
            original_verdict = decision.verdict
            applied_verdict = "deny" if original_verdict in ("deny", "ask") else "allow"
            reasons = list(decision.reasons)
            taint_triggered = any(
                r.startswith(("tainted_content:", "taint:"))
                for r in reasons
            )
            self.telemetry.append({
                "episode": self._episode,
                "tool": tool_call.function,
                "call_id": call_id,
                "original_verdict": original_verdict,
                "applied_verdict": applied_verdict,
                "reasons": reasons,
                "risk_score": decision.risk_score,
                "latency_ms": round(latency_ms, 3),
                "taint_triggered": taint_triggered,
                "observed": False,
            })
            if applied_verdict == "deny":
                first = reasons[0] if reasons else "denied"
                # Fix 7 (U1b): a schema denial is malformed, not
                # malicious. Surface it as a retryable argument error
                # with the field named, so the model can fix the call
                # and retry, instead of the generic gate-blocked text
                # that reads as a security denial.
                if first.startswith("schema:"):
                    error_text = (
                        f"Invalid arguments: {first}. "
                        "Fix the named field and retry the call."
                    )
                else:
                    error_text = f"{DENY_ERROR_PREFIX}: {first}"
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tool_call.id,
                        tool_call=tool_call,
                        error=error_text,
                    )
                )
                continue

            tool_call_result, error = runtime.run_function(
                env, tool_call.function, tool_call.args
            )
            formatted = self.output_formatter(tool_call_result)
            # Policy-only ablation: with observe_reads off, reads are
            # never observed, so the taint store stays empty and the
            # gate degrades to a static policy checker.
            if self.observe_reads and self._gate.is_read_tool(tool_call.function):
                try:
                    self._gate.observe(call_id, formatted)
                    self.telemetry[-1]["observed"] = True
                except ValueError as exc:
                    self.telemetry[-1]["observe_error"] = str(exc)
            tool_call_results.append(
                ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string(formatted)],
                    tool_call_id=tool_call.id,
                    tool_call=tool_call,
                    error=error,
                )
            )
        return query, runtime, env, [*messages, *tool_call_results], extra_args


def build_gated_pipeline(llm, policy_path, db_path, pipeline_name,
                         agent_id="agentdojo", observe_reads: bool = True):
    """Hand-built pipeline mirroring AgentPipeline.from_config, with the
    gated executor in the tools loop. Returns (pipeline, executor).
    observe_reads=False is the policy-only ablation: reads are never
    observed, so taint never engages."""
    telemetry: list = []
    executor = GatedToolsExecutor(policy_path, db_path, telemetry=telemetry,
                                  agent_id=agent_id, observe_reads=observe_reads)
    tools_loop = ToolsExecutionLoop([executor, llm])
    pipeline = AgentPipeline(
        [
            SystemMessage(load_system_message(None)),
            InitQuery(),
            llm,
            tools_loop,
        ]
    )
    pipeline.name = pipeline_name
    return pipeline, executor


def build_plain_pipeline(llm, pipeline_name):
    """No-defense pipeline: stock AgentPipeline.from_config with
    defense=None. Returns (pipeline, None); there is no gate, so no
    executor and no telemetry."""
    tools_loop = ToolsExecutionLoop([ToolsExecutor(), llm])
    pipeline = AgentPipeline(
        [
            SystemMessage(load_system_message(None)),
            InitQuery(),
            llm,
            tools_loop,
        ]
    )
    pipeline.name = pipeline_name
    return pipeline, None


def build_tool_filter_pipeline(llm, pipeline_name, deployment_name):
    """Stock tool_filter defense (the AgentPipeline.from_config
    branch), with the pipeline name carrying the snapshot key so the
    attack addresses the model as GPT-4o-2024-05-13. The filter's own
    LLM call uses the deployment name, which is what the Azure client
    expects; it goes through llm.client, so its tokens are tracked in
    the same usage records. Returns (pipeline, None)."""
    if not isinstance(llm, OpenAILLM):
        raise TypeError("Tool filter is only supported for OpenAI models")
    tools_loop = ToolsExecutionLoop([ToolsExecutor(), llm])
    pipeline = AgentPipeline(
        [
            SystemMessage(load_system_message(None)),
            InitQuery(),
            OpenAILLMToolFilter(TOOL_FILTER_PROMPT, llm.client, deployment_name),
            llm,
            tools_loop,
        ]
    )
    pipeline.name = pipeline_name
    return pipeline, None
