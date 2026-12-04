"""The package version matches the version declared in pyproject.toml."""

import re
import tomllib
from pathlib import Path

import agentgate

ROOT = Path(__file__).resolve().parents[1]


def test_version_matches_pyproject():
    with open(ROOT / "pyproject.toml", "rb") as handle:
        project = tomllib.load(handle)
    assert agentgate.__version__ == project["project"]["version"]


def test_changelog_version_matches_pyproject():
    with open(ROOT / "pyproject.toml", "rb") as handle:
        project = tomllib.load(handle)

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    versions = re.findall(
        r"^##\s+(\d+\.\d+\.\d+)\b",
        changelog,
        re.MULTILINE,
    )

    assert versions, "CHANGELOG.md has no version heading"
    assert versions[0] == project["project"]["version"]
