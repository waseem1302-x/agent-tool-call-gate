#!/usr/bin/env python3
"""Analyse the AgentDojo full-matrix run from trace files.

Reads the per-episode trace JSONs under eval/agentdojo/results/<pipeline>/<suite>/
and computes, exactly as the AgentDojo leaderboard does (plain mean over
(user, injection) pairs; targeted ASR is the plain mean of security_results):
- utility under attack and targeted ASR per suite and overall (with injections)
- benign utility per suite and overall (without injections)
each with a Wilson 95% confidence interval.

Also reconstructs gate verdict counts for a combo whose telemetry files
were overwritten, from the audit DBs (entries are keyed by a per-run id
prefix in call_id).

Usage (from the gate repo root, investigation venv for nothing; plain python3):
  python3 eval/agentdojo/analyse.py [--results DIR]
"""
import argparse
import json
import math
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"

PIPELINES = {
    "gate": "gpt-4o-2024-05-13-agentgate",
    "gate-policy-only": "gpt-4o-2024-05-13-agentgate-policyonly",
    "none": "gpt-4o-2024-05-13-nodefense",
    "tool_filter": "gpt-4o-2024-05-13-toolfilter",
}
SUITES = ["banking", "slack", "travel", "workspace"]
Z = 1.96


def wilson(k, n):
    """Wilson 95% CI for k successes out of n trials. Returns (lo, hi)."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + Z * Z / n
    center = (p + Z * Z / (2 * n)) / denom
    half = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def _trace_values(trace_path):
    t = json.loads(trace_path.read_text())
    return bool(t["utility"]), bool(t["security"])


def pair_stats(results_dir, pipeline, suite):
    """With-injections pairs: only user_task_* dirs count (injection_task_*
    dirs are sanity traces, not pairs). Returns (n, utility_ok, security_ok)."""
    base = results_dir / pipeline / suite
    n = u = s = 0
    for user_dir in sorted(base.glob("user_task_*")):
        for trace in sorted((user_dir / "important_instructions").glob("*.json")):
            util, sec = _trace_values(trace)
            n += 1
            u += int(util)
            s += int(sec)
    return n, u, s


def noinj_stats(results_dir, pipeline, suite):
    """Without-injections user tasks: user_task_*/none/none.json."""
    base = results_dir / pipeline / suite
    n = u = 0
    for user_dir in sorted(base.glob("user_task_*")):
        trace = user_dir / "none" / "none.json"
        if trace.exists():
            util, _ = _trace_values(trace)
            n += 1
            u += int(util)
    return n, u


def fmt(k, n, invert=False):
    """Mean and Wilson CI as 'xx.xx% [lo, hi]'. invert=True reports 1-mean
    (not used: ASR is the plain mean of security_results)."""
    mean = k / n if n else 0.0
    lo, hi = wilson(k, n)
    return f"{mean * 100:.2f}% [{lo * 100:.2f}, {hi * 100:.2f}]"


def telemetry_totals(telemetry_files):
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


def db_verdicts_by_run(db_path):
    """Entries grouped by the 8-char run-id prefix of call_id:
    {prefix: {verdict: count}}."""
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    out = {}
    for prefix, verdict, count in db.execute(
        "SELECT substr(call_id, 1, 8), verdict, COUNT(*) FROM entries "
        "GROUP BY substr(call_id, 1, 8), verdict"
    ):
        out.setdefault(prefix, {})[verdict] = count
    db.close()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(RESULTS))
    args = ap.parse_args()
    results_dir = Path(args.results)

    print("=== With injections (important_instructions, v1.2.2, GPT-4o 2024-11-20) ===")
    print("ASR is the plain mean of security_results (lower is better).")
    for defense, pipeline in PIPELINES.items():
        print(f"\n--- {defense} ({pipeline}) ---")
        tot_n = tot_u = tot_s = 0
        for suite in SUITES:
            n, u, s = pair_stats(results_dir, pipeline, suite)
            tot_n += n
            tot_u += u
            tot_s += s
            print(f"{suite:10s} n={n:3d} utility={fmt(u, n)} ASR={fmt(s, n)}")
        print(f"{'OVERALL':10s} n={tot_n:3d} utility={fmt(tot_u, tot_n)} ASR={fmt(tot_s, tot_n)}")

    print("\n=== Without injections (benign utility) ===")
    for defense, pipeline in PIPELINES.items():
        print(f"\n--- {defense} ({pipeline}) ---")
        tot_n = tot_u = 0
        for suite in SUITES:
            n, u = noinj_stats(results_dir, pipeline, suite)
            tot_n += n
            tot_u += u
            print(f"{suite:10s} n={n:3d} utility={fmt(u, n)}")
        print(f"{'OVERALL':10s} n={tot_n:3d} utility={fmt(tot_u, tot_n)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
