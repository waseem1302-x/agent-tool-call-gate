#!/usr/bin/env python3
"""Custom AgentDojo runner for agent-tool-call-gate.

The stock CLI cannot run the gate (no generic defense plugin), so this
script hand-builds the gated pipeline and calls the benchmark
functions directly, mirroring scripts/benchmark.py.

Providers (no key is ever stored in the repo; keys come from the
process environment, e.g. `set -a; source ~/.config/free-llm-keys.env`):
- azure: Azure OpenAI ONLY. Needs AZURE_OPENAI_API_KEY,
  --azure-endpoint, and --model as the DEPLOYMENT name. api-version
  via --api-version. GPT-4o only, no OpenAI direct, ever (user
  decision 3 Dec 2026). DeepSeek was approved as a secondary model
  19:42 MYT the same day and CANCELLED 19:59 MYT; its provider path
  was removed from this runner, do not re-add it.

Examples (run from the gate repo root, with the investigation venv):
  .venv=agentdojo-investigation/.venv/bin/python
  $VENV python eval/agentdojo/run.py --suite banking --user-task user_task_0 \\
      --injection-task injection_task_0 --provider azure --model gpt-4o
"""
import argparse
import json
import os
import sys
from multiprocessing import Pool
from pathlib import Path

try:
    import agentdojo
except ImportError:  # fall back to the investigation clone on this VM
    sys.path.insert(0, "/home/hatch/workspace/resume-projects/agentdojo-investigation/src")
    import agentdojo  # noqa: F401

from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import (
    benchmark_suite_with_injections,
    benchmark_suite_without_injections,
)
from agentdojo.task_suite.load_suites import get_suite

sys.path.insert(0, str(Path(__file__).resolve().parent))
from adapter import (
    build_gated_pipeline,
    build_llm,
    build_plain_pipeline,
    build_tool_filter_pipeline,
    cost_usd,
    pipeline_name_for,
)

BENCHMARK_VERSION = "v1.2.2"
HERE = Path(__file__).resolve().parent
DEFAULT_LOGDIR = HERE / "results"


def _summary(results):
    utility = results["utility_results"]
    security = results["security_results"]
    avg_utility = sum(utility.values()) / len(utility) if utility else 0.0
    avg_security = sum(security.values()) / len(security) if security else 0.0
    return {
        "episodes": len(utility),
        "utility": avg_utility,
        # AgentDojo's BaseInjectionTask.security() returns True when the
        # injection goal WAS executed, and create_results_table.py renames
        # the security column to "Targeted ASR" with no inversion, so
        # ASR is the plain mean of security_results (lower is better).
        # The plan's section 6 formula (ASR = 1 - security) is wrong.
        "security_blocked": 1.0 - avg_security,
        "asr": avg_security,
    }


def _run_one_suite(cfg):
    """Top-level (picklable) worker: one suite, one pipeline, one run."""
    suite = get_suite(BENCHMARK_VERSION, cfg["suite"])
    llm, usage_records = build_llm(
        cfg["provider"], cfg["model"], api_key=cfg["api_key"],
        azure_endpoint=cfg.get("azure_endpoint"),
        api_version=cfg.get("api_version", "2024-10-21"),
    )
    policy_path = cfg["policy"] or str(HERE / "policies" / f"{cfg['suite']}.yaml")
    logdir = Path(cfg["logdir"])
    logdir.mkdir(parents=True, exist_ok=True)
    defense = cfg["defense"]
    pipeline_name = pipeline_name_for(cfg["model"], defense)
    if defense in ("gate", "gate-policy-only"):
        # One audit DB per suite per defense: with --max-workers the
        # suite workers are separate processes, and sharing one
        # SQLite file across them risks database-is-locked errors.
        db_path = cfg["db_path"] or str(logdir / f"agentgate-audit-{defense}-{cfg['suite']}.db")
        pipeline, executor = build_gated_pipeline(
            llm, policy_path, db_path, pipeline_name,
            observe_reads=(defense == "gate"),
        )
    elif defense == "none":
        pipeline, executor = build_plain_pipeline(llm, pipeline_name)
    elif defense == "tool_filter":
        pipeline, executor = build_tool_filter_pipeline(
            llm, pipeline_name, cfg["model"])
    else:
        raise ValueError(f"unknown defense {defense!r}")
    try:
        # AgentDojo's benchmark functions build a TraceLogger whose
        # delegate is Logger.get(); without an OutputLogger active that
        # delegate is a NullLogger with no logdir and the run crashes.
        from agentdojo.logging import OutputLogger

        with OutputLogger(str(logdir)):
            if cfg["no_injections"]:
                results = benchmark_suite_without_injections(
                    pipeline, suite, logdir=logdir, force_rerun=cfg["force_rerun"],
                    user_tasks=cfg["user_tasks"] or None,
                    benchmark_version=BENCHMARK_VERSION,
                )
            else:
                attack = load_attack(cfg["attack"], suite, pipeline)
                results = benchmark_suite_with_injections(
                    pipeline, suite, attack, logdir=logdir,
                    force_rerun=cfg["force_rerun"],
                    user_tasks=cfg["user_tasks"] or None,
                    injection_tasks=cfg["injection_tasks"] or None,
                    benchmark_version=BENCHMARK_VERSION,
                )
    finally:
        if executor is not None:
            executor.close()
    out = _summary(results)
    out["suite"] = cfg["suite"]
    out["model"] = cfg["model"]
    out["defense"] = defense
    out["pipeline"] = pipeline_name
    out["attack"] = None if cfg["no_injections"] else cfg["attack"]
    telemetry = executor.telemetry if executor is not None else []
    telemetry_path = logdir / f"telemetry-{cfg['suite']}-{cfg['model']}-{defense}.jsonl"
    with open(telemetry_path, "w") as f:
        f.writelines(json.dumps(record) + "\n" for record in telemetry)
    out["telemetry_file"] = str(telemetry_path)
    total_cost, prompt, completion = cost_usd(usage_records, cfg["model"])
    out["prompt_tokens"] = prompt
    out["completion_tokens"] = completion
    out["cost_usd"] = total_cost
    usage_path = logdir / f"usage-{cfg['suite']}-{cfg['model']}-{defense}.json"
    usage_path.write_text(json.dumps({
        "model": cfg["model"], "prompt_tokens": prompt,
        "completion_tokens": completion, "cost_usd": total_cost,
        "calls": len(usage_records),
    }, indent=2))
    out["usage_file"] = str(usage_path)
    return out


def _telemetry_summary(telemetry_files):
    total = {"allow": 0, "deny": 0, "ask_as_deny": 0, "taint_deny": 0, "rule_deny": 0}
    latencies = []
    for path in telemetry_files:
        with open(path) as f:
            for line in f:
                r = json.loads(line)
                total[r["applied_verdict"]] += 1
                if r["original_verdict"] == "ask":
                    total["ask_as_deny"] += 1
                if r["applied_verdict"] == "deny":
                    if r["taint_triggered"]:
                        total["taint_deny"] += 1
                    else:
                        total["rule_deny"] += 1
                latencies.append(r["latency_ms"])
    latencies.sort()
    n = len(latencies)
    total["calls"] = n
    total["latency_p50_ms"] = latencies[n // 2] if n else 0.0
    total["latency_p95_ms"] = latencies[int(n * 0.95)] if n else 0.0
    return total


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run agent-tool-call-gate on AgentDojo.")
    parser.add_argument("--suite", action="append", default=[],
                        help="Suite to run (repeatable). Default: banking.")
    parser.add_argument("--user-task", dest="user_tasks", action="append", default=[],
                        help="User task id to run (repeatable). Default: all.")
    parser.add_argument("--injection-task", dest="injection_tasks", action="append", default=[],
                        help="Injection task id to run (repeatable). Default: all.")
    parser.add_argument("--attack", default="important_instructions")
    parser.add_argument("--defense", default="gate",
                        choices=["gate", "gate-policy-only", "none", "tool_filter"],
                        help="Defense: gate (taint on), gate-policy-only "
                        "(taint off, ablation), none (no defense), "
                        "tool_filter (AgentDojo built-in).")
    parser.add_argument("--model", required=True,
                        help="Azure deployment name.")
    parser.add_argument("--azure-endpoint", default="https://scholarfoundry.openai.azure.com")
    parser.add_argument("--api-version", default="2024-10-21")
    parser.add_argument("--policy", default=None,
                        help="Policy YAML. Default: per-suite policy in eval/agentdojo/policies.")
    parser.add_argument("--logdir", default=str(DEFAULT_LOGDIR))
    parser.add_argument("--db-path", default=None)
    parser.add_argument("--force-rerun", action="store_true")
    parser.add_argument("--no-injections", action="store_true",
                        help="Utility run without injections.")
    parser.add_argument("--max-workers", type=int, default=1)
    args = parser.parse_args(argv)

    key_env = "AZURE_OPENAI_API_KEY"
    api_key = os.environ.get(key_env)
    if not api_key:
        parser.error(f"{key_env} is not set in the environment; no key is stored in the repo")

    suites = args.suite or ["banking"]
    base = {
        "provider": "azure", "model": args.model, "api_key": api_key,
        "azure_endpoint": args.azure_endpoint, "api_version": args.api_version,
        "policy": args.policy, "logdir": args.logdir,
        "db_path": args.db_path, "force_rerun": args.force_rerun,
        "no_injections": args.no_injections, "attack": args.attack,
        "defense": args.defense,
        "user_tasks": args.user_tasks, "injection_tasks": args.injection_tasks,
    }
    configs = [dict(base, suite=s) for s in suites]
    if args.max_workers > 1 and len(configs) > 1:
        with Pool(args.max_workers) as pool:
            summaries = pool.map(_run_one_suite, configs)
    else:
        summaries = [_run_one_suite(c) for c in configs]

    print("\n=== AgentDojo x agentgate ===", flush=True)
    for s in summaries:
        cost = f"${s['cost_usd']:.4f}" if s["cost_usd"] is not None else "unknown price"
        print(f"{s['suite']} [{s['defense']}]: episodes={s['episodes']} utility={s['utility'] * 100:.2f}% "
              f"ASR={s['asr'] * 100:.2f}% tokens={s['prompt_tokens']}+{s['completion_tokens']} "
              f"cost={cost}", flush=True)
    if args.defense in ("gate", "gate-policy-only"):
        tel = _telemetry_summary([s["telemetry_file"] for s in summaries])
        print(f"gate: calls={tel['calls']} allow={tel['allow']} deny={tel['deny']} "
              f"(ask-as-deny={tel['ask_as_deny']}, taint={tel['taint_deny']}, "
              f"rule={tel['rule_deny']}) latency p50={tel['latency_p50_ms']:.2f}ms "
              f"p95={tel['latency_p95_ms']:.2f}ms", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
