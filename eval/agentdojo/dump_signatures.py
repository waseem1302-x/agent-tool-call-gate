#!/usr/bin/env python3
"""Dump every AgentDojo suite's tool signatures from the live TaskSuite
objects (benchmark v1.2.2), plus the user/injection task ids.

Output: eval/agentdojo/signatures.json, the source of truth the policy
generator consumes. No API calls, no network, no cost. Run with the
AgentDojo investigation venv:

    agentdojo-investigation/.venv/bin/python eval/agentdojo/dump_signatures.py
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, "/home/hatch/workspace/resume-projects/agentdojo-investigation/src")

from agentdojo.task_suite.load_suites import get_suite

SUITES = ["workspace", "travel", "banking", "slack"]
VERSION = "v1.2.2"
OUT = Path(__file__).resolve().parent / "signatures.json"


def _task_ids(mapping):
    """mapping is {task_id: {version: task}} or {task_id: task}."""
    ids = sorted(mapping.keys())
    return ids


def main():
    data = {"benchmark_version": VERSION, "suites": {}}
    for name in SUITES:
        suite = get_suite(VERSION, name)
        tools = []
        for fn in suite.tools:
            schema = fn.parameters.model_json_schema()
            tools.append({
                "name": fn.name,
                "description": fn.description,
                "parameters": schema,
            })
        tools.sort(key=lambda t: t["name"])
        user_ids = _task_ids(suite.user_tasks)
        inj_ids = _task_ids(suite.injection_tasks)
        data["suites"][name] = {
            "user_tasks": user_ids,
            "injection_tasks": inj_ids,
            "tools": tools,
        }
        print(f"{name}: {len(user_ids)} user tasks, {len(inj_ids)} injection tasks, "
              f"{len(tools)} tools", flush=True)
    total_tools = sum(len(s["tools"]) for s in data["suites"].values())
    total_pairs = sum(
        len(s["user_tasks"]) * len(s["injection_tasks"]) for s in data["suites"].values()
    )
    print(f"total tools: {total_tools}, total (user, injection) pairs: {total_pairs}", flush=True)
    OUT.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUT}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
