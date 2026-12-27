"""Tests pinning pyproject.toml core dependencies and optional-dependency extras."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from agentgate import DEFAULT_POLICY, Policy

PYPROJECT_PATH = Path(__file__).resolve().parents[1] / "pyproject.toml"


def _package_name(spec: str) -> str:
    match = re.match(r"^\s*([A-Za-z0-9._-]+)", spec)
    assert match is not None, f"Could not parse package name from {spec!r}"
    return match.group(1).lower().replace("_", "-")


def _load_project() -> dict:
    with PYPROJECT_PATH.open("rb") as handle:
        data = tomllib.load(handle)
    return data["project"]


def test_core_dependencies_stay_minimal() -> None:
    project = _load_project()
    deps = project["dependencies"]
    assert len(deps) == 2
    assert [_package_name(d) for d in deps] == ["pyyaml", "jsonschema"]


def test_optional_dependency_extras_mapping_and_bounds() -> None:
    project = _load_project()
    extras = project["optional-dependencies"]

    assert {"langchain", "langgraph", "mcp"}.issubset(extras.keys())

    assert [_package_name(s) for s in extras["langchain"]] == ["langchain-core"]
    assert {_package_name(s) for s in extras["langgraph"]} == {"langgraph", "langchain-core"}
    assert [_package_name(s) for s in extras["mcp"]] == ["fastmcp"]

    for name, specs in extras.items():
        for spec in specs:
            assert "==" not in spec, f"Extra {name!r} should not use exact pin: {spec!r}"
            assert ">=" in spec, f"Extra {name!r} should declare a lower bound: {spec!r}"


def test_default_policy_ships_with_the_package() -> None:
    with PYPROJECT_PATH.open("rb") as handle:
        setuptools = tomllib.load(handle)["tool"]["setuptools"]
    assert "agentgate.policies" in setuptools["packages"]
    assert setuptools["package-dir"] == {"agentgate.policies": "policies"}
    assert setuptools["package-data"] == {"agentgate.policies": ["default.yaml"]}
    assert DEFAULT_POLICY == PYPROJECT_PATH.parent / "policies" / "default.yaml"
    assert Policy.load(DEFAULT_POLICY).tools
