"""Guard against the CI failure of 2 Dec 2026: the workflow installed only
requirements-dev.txt, so tests/test_mcp.py failed at collection with
ModuleNotFoundError: No module named 'mcp' (and the demo tests would have
failed next on the missing langgraph import). The workflow must install the
demo and MCP requirement files too, so the full suite runs in CI exactly as
it runs locally.

Also guard the lint scope (issue #2): CI linted `agentgate tests fuzz
integrations` while CONTRIBUTING.md told contributors to lint `agentgate
tests demo mcp_server`, so each side silently skipped directories the other
checked. Both now lint the union of the two scopes, and the test below pins
them to the same list so they cannot drift apart again. The README "run the
checks" snippet showed a third, narrower command (`agentgate tests`); it is
pinned to the same list too, so all three agree.
"""

import re

from conftest import ROOT

# The agreed lint scope: every directory either side used to check, so
# aligning the two dropped no coverage from either.
LINT_SCOPE = ["agentgate", "tests", "demo", "mcp_server", "fuzz", "integrations"]


def _lint_scope(text: str) -> list[str]:
    match = re.search(r"ruff check ([a-z_]+(?: [a-z_]+)*)\s*$", text, re.MULTILINE)
    assert match is not None, "no `ruff check <dirs>` command found"
    return match.group(1).split()


def test_ci_installs_demo_and_mcp_requirements():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "demo/requirements-demo.txt" in workflow
    assert "mcp_server/requirements-mcp.txt" in workflow


def test_ci_contributing_and_readme_lint_the_same_directories():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    contributing = (ROOT / "CONTRIBUTING.md").read_text()
    readme = (ROOT / "README.md").read_text()
    assert _lint_scope(workflow) == LINT_SCOPE
    assert _lint_scope(contributing) == LINT_SCOPE
    assert _lint_scope(readme) == LINT_SCOPE


def test_ci_tests_supported_python_versions():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    for version in ('"3.12"', '"3.13"', '"3.14"'):
        assert version in workflow
