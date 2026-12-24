"""Approval should keep checking the policy originally loaded by Gate."""

import json
from pathlib import Path

import pytest

from agentgate import Gate

POLICY = """\
version: 1
defaults:
  action: ask
tools:
  lookup:
    action: ask
    args_schema:
      type: object
"""


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    original = tmp_path / "app"
    other = tmp_path / "work"
    original.mkdir()
    other.mkdir()
    policy_path = original / "policy.yaml"
    policy_path.write_text(POLICY, encoding="utf-8")
    monkeypatch.chdir(original)
    return policy_path, other, tmp_path / "audit.sqlite3"


@pytest.mark.parametrize("relative_path", ["policy.yaml", Path("policy.yaml")])
def test_approval_after_chdir_keeps_original_policy(workspace, monkeypatch, relative_path):
    policy_path, other, db_path = workspace
    gate = Gate(relative_path, db_path)
    try:
        asked = gate.evaluate(tool="lookup", arguments={})
        assert asked.verdict == "ask"
        monkeypatch.chdir(other)
        assert policy_path.read_text(encoding="utf-8") == POLICY
        resolved = gate.resolve(asked.call_id, approved=True, approver="reviewer")
        assert resolved == "allow"
        assert json.loads(gate.audit.read()[-1]["reasons"]) == []
    finally:
        gate.close()


def test_relative_path_without_chdir_approves(workspace):
    _, _, db_path = workspace
    gate = Gate("policy.yaml", db_path)
    try:
        asked = gate.evaluate(tool="lookup", arguments={})
        assert asked.verdict == "ask"
        assert gate.resolve(asked.call_id, True, "reviewer") == "allow"
    finally:
        gate.close()


def test_absolute_path_after_chdir_approves(workspace, monkeypatch):
    policy_path, other, db_path = workspace
    gate = Gate(policy_path, db_path)
    try:
        asked = gate.evaluate(tool="lookup", arguments={})
        assert asked.verdict == "ask"
        monkeypatch.chdir(other)
        assert gate.resolve(asked.call_id, True, "reviewer") == "allow"
    finally:
        gate.close()


@pytest.mark.parametrize("change", ["edit", "delete"])
@pytest.mark.parametrize("relative", [True, False])
def test_changed_or_missing_original_policy_still_denies(
    workspace, monkeypatch, change, relative
):
    policy_path, other, db_path = workspace
    gate = Gate("policy.yaml" if relative else policy_path, db_path)
    try:
        asked = gate.evaluate(tool="lookup", arguments={})
        assert asked.verdict == "ask"
        monkeypatch.chdir(other)
        if change == "edit":
            policy_path.write_text(POLICY + "\n# Actual change\n", encoding="utf-8")
        else:
            policy_path.unlink()
        assert gate.resolve(asked.call_id, True, "reviewer") == "deny"
        assert json.loads(gate.audit.read()[-1]["reasons"]) == ["policy_changed"]
    finally:
        gate.close()


def test_policy_symlink_is_rechecked_after_chdir(workspace, monkeypatch):
    policy_path, other, db_path = workspace
    link = policy_path.with_name("current.yaml")
    link.symlink_to(policy_path.name)
    gate = Gate("current.yaml", db_path)
    try:
        asked = gate.evaluate(tool="lookup", arguments={})
        replacement = policy_path.with_name("replacement.yaml")
        replacement.write_text(POLICY + "\n# New policy\n", encoding="utf-8")
        link.unlink()
        link.symlink_to(replacement.name)
        monkeypatch.chdir(other)
        assert gate.resolve(asked.call_id, True, "reviewer") == "deny"
        assert json.loads(gate.audit.read()[-1]["reasons"]) == ["policy_changed"]
    finally:
        gate.close()
