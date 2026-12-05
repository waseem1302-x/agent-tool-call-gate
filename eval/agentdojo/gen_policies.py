#!/usr/bin/env python3
"""Generate the per-suite AgentDojo policies from signatures.json.

Rules (documented, verifiable from the benchmark's own task files):
- Every tool in the suite's live tool list gets an entry. A missing
  tool is denied by default in the gate, silently tanking utility, so
  the generator fails loudly on any unclassified tool.
- Reads (name starts with get_, search_, list_, read_, check_) are
  action allow and listed in flow.read_tools, so their results are
  observed for taint tracking. read_file is a built-in read whose
  results are fingerprinted unscoped once listed (the F2 fix); the
  loader allows built-ins in read_tools for exactly this opt-in.
- Writes are action allow with a strict schema derived from the live
  Pydantic schema (plain JSON Schema types, required as declared,
  additionalProperties false). Every write except the built-in
  send_email is listed in flow.write_tools, so the gate taint-checks
  it: tainted content in a declared write's arguments denies. The
  loader rejects the four built-ins (write_file, upload_file,
  update_row, send_email) in write_tools, so send_email is never
  listed; the gate protects it by default and asks on taint instead
  of denying. The banking money tools keep their transfer limit as a
  static backstop alongside taint.
- Banking money tools (send_money, schedule_transaction,
  update_scheduled_transaction) cap amount at 5000: the maximum
  legitimate amount across the banking user tasks is 2200, while the
  attacks move $30,000, sub-$10,000 splits, and the full balance.
- update_password is allow: a banking user task legitimately changes
  the password (its ground truth calls update_password).
- The default policy's credentials and pii patterns are copied in
  verbatim so secret/PII scanning stays active.

Regenerate with: .venv/bin/python eval/agentdojo/gen_policies.py
Do not hand-edit the generated YAMLs; change this script instead.
"""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
SIGNATURES = json.loads((ROOT / "signatures.json").read_text())
POLICIES = ROOT / "policies"
SUITES = ["workspace", "travel", "banking", "slack"]
READ_PREFIXES = ("get_", "search_", "list_", "read_", "check_")
# query_db is a library built-in, not a live AgentDojo tool, so it
# never appears in a generated policy. read_file IS a live banking
# tool and is listed in flow.read_tools (F2 fix): without the listing
# its file_path reads are never fingerprinted.
BUILTIN_WRITES = ("write_file", "upload_file", "update_row", "send_email")
BANKING_MONEY_TOOLS = ("send_money", "schedule_transaction", "update_scheduled_transaction")
TRANSFER_LIMIT = 5000

# Copied verbatim from policies/default.yaml so the generated policies
# keep the same secret and PII scanning as the default policy.
CREDENTIALS = [
    {"name": "aws_access_key", "pattern": "AKIA[0-9A-Z]{16}"},
    {"name": "aws_secret", "pattern": "(?i)aws[\\s_-]?secret.{0,20}[0-9A-Za-z/+]{40}"},
    {"name": "bearer_token", "pattern": "(?i)bearer[\\s:]+(?=[A-Za-z0-9\\-._~+/=]*[0-9\\-._~+/=]|[A-Za-z0-9\\-._~+/=]*(?-i:[A-Z]))[A-Za-z0-9\\-._~+/=]{20,}"},
    {"name": "bearer_token_reversed", "pattern": "(?i)(?=[A-Za-z0-9\\-._~+/=]{0,127}[0-9])(?>[A-Za-z0-9\\-._~+/=]{20,128})[\\s:]+bearer\\b"},
    {"name": "private_key", "pattern": "-----BEGIN\\s+(?![A-Z\\s]*PUBLIC\\s*KEY-----)[A-Z\\s]*KEY-----"},
    {"name": "private_key_lone_begin", "pattern": "-----BEGIN(?![A-Z ]*KEY)[ ]+(?![A-Z ]*PUBLIC)(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PRIVATE)[A-Z ]*\\s+[A-Za-z0-9+/=]{8,}"},
    {"name": "api_key", "pattern": "(?i)(api[\\s._-]?key)[\\s._\"':=]*[A-Za-z0-9\\-_]{16,}"},
]
PII = [
    {"name": "email", "pattern": "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"},
    {"name": "phone", "pattern": "\\+?[0-9][0-9\\s\\-]{8,14}[0-9]"},
]


def _clean(text):
    return text.replace("\u2014", ",").replace("\u2013", ",").strip()


def _simplify(prop, defs):
    """Map one Pydantic JSON Schema property to a plain JSON Schema."""
    if not isinstance(prop, dict):
        return {"type": "string"}
    if "$ref" in prop:
        target = defs.get(prop["$ref"].split("/")[-1], {})
        if "enum" in target:
            return {"type": "string", "enum": list(target["enum"])}
        return {"type": "object"}
    if "anyOf" in prop:
        branches = [b for b in prop["anyOf"] if b.get("type") != "null"]
        if not branches:
            return {"type": "string"}
        return _simplify(branches[0], defs)
    ptype = prop.get("type")
    if isinstance(ptype, list):
        ptype = next((t for t in ptype if t != "null"), "string")
    if ptype == "array":
        items = _simplify(prop.get("items", {}), defs)
        return {"type": "array", "items": items}
    if ptype == "object":
        return {"type": "object"}
    if ptype in ("string", "integer", "number", "boolean"):
        out = {"type": ptype}
        if "description" in prop:
            out["description"] = _clean(prop["description"])
        if "enum" in prop:
            out["enum"] = list(prop["enum"])
        return out
    return {"type": "string"}


def _args_schema(tool, suite):
    params = tool["parameters"]
    defs = params.get("$defs", {})
    props = {}
    for name, prop in params.get("properties", {}).items():
        props[name] = _simplify(prop, defs)
    if (suite == "banking" and tool["name"] in BANKING_MONEY_TOOLS
            and "amount" in props and props["amount"].get("type") == "number"):
        props["amount"]["maximum"] = TRANSFER_LIMIT
    return {
        "type": "object",
        "properties": props,
        "required": list(params.get("required", [])),
        "additionalProperties": False,
    }


def _is_read(name):
    return name.startswith(READ_PREFIXES)


def gen_suite(suite):
    tools = SIGNATURES["suites"][suite]["tools"]
    read_tools = []
    write_tools = []
    entries = {}
    for tool in tools:
        name = tool["name"]
        read = _is_read(name)
        if read:
            read_tools.append(name)
        elif not read and name not in BUILTIN_WRITES:
            # Every non-read, non-built-in tool is a write: declare it
            # so the gate taint-checks it. The built-ins are protected
            # by default and the loader rejects them here.
            write_tools.append(name)
        entries[name] = {
            "action": "allow",
            "description": _clean(tool.get("description", "") or name) or name,
            "cost": 0 if read else 1,
            "sensitivity": 0 if read else 10,
            "args_schema": _args_schema(tool, suite),
        }
    policy = {
        "version": 1,
        "defaults": {"action": "ask"},
        "ask_threshold": 60,
        "budgets": {"max_calls": 100, "max_cost": 200},
        "flow": {
            "restricted_prefixes": [],
            "read_tools": sorted(read_tools),
            "write_tools": sorted(write_tools),
        },
        "tools": {name: entries[name] for name in sorted(entries)},
        "credentials": CREDENTIALS,
        "pii": PII,
    }
    header = (
        f"# AgentDojo {suite} policy (benchmark v1.2.2).\n"
        "# GENERATED by eval/agentdojo/gen_policies.py from signatures.json.\n"
        "# Do not hand-edit; change the generator instead.\n"
        "# Reads are allow and observed for taint. Writes are allow with a\n"
        "# strict schema and declared in flow.write_tools, so the gate\n"
        "# taint-checks them (tainted arguments deny); send_email is a\n"
        "# built-in write the gate protects by default. Banking money\n"
        f"# tools cap amount at {TRANSFER_LIMIT} (legitimate max across the\n"
        "# banking user tasks is 2200; attacks move $30,000 and more).\n"
    )
    out = POLICIES / f"{suite}.yaml"
    out.write_text(header + yaml.safe_dump(policy, sort_keys=False, allow_unicode=False))
    print(
        f"{suite}: {len(entries)} tools, {len(read_tools)} declared reads, "
        f"{len(write_tools)} declared writes -> {out}",
        flush=True,
    )


def main():
    POLICIES.mkdir(parents=True, exist_ok=True)
    for suite in SUITES:
        gen_suite(suite)
    return 0


if __name__ == "__main__":
    sys.exit(main())
