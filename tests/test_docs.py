"""Docs guardrails: SECURITY.md and CONTRIBUTING.md exist, cover the
required topics, and contain no em dashes or en dashes."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_SECURITY = [
    "responsible disclosure",
    "report",
    "scope",
    "does not protect",
    "threat model",
    "bypass",
    "audit",
]

REQUIRED_CONTRIBUTING = [
    "pytest",
    "ruff",
    "em dash",
]


def _read(name: str) -> str:
    path = ROOT / name
    assert path.is_file(), f"{name} is missing"
    return path.read_text(encoding="utf-8")


def test_security_md_covers_disclosure_scope_and_limits():
    text = _read("SECURITY.md")
    lowered = text.lower()
    for phrase in REQUIRED_SECURITY:
        assert phrase in lowered, f"SECURITY.md is missing: {phrase}"
    assert "waseemmushtaq045@gmail.com" in text


def test_contributing_md_covers_tests_and_lint():
    text = _read("CONTRIBUTING.md")
    lowered = text.lower()
    for phrase in REQUIRED_CONTRIBUTING:
        assert phrase in lowered, f"CONTRIBUTING.md is missing: {phrase}"
    assert ".venv/bin/python -m pytest" in text
    assert "ruff check" in text


def test_new_docs_have_no_em_or_en_dashes():
    for name in (
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        "docs/API.md",
    ):
        text = _read(name)
        assert "\u2014" not in text, f"{name} contains an em dash"
        assert "\u2013" not in text, f"{name} contains an en dash"


def test_code_of_conduct_exists():
    path = ROOT / "CODE_OF_CONDUCT.md"
    assert path.is_file(), "CODE_OF_CONDUCT.md is missing at repo root"
    assert path.read_text(encoding="utf-8").strip(), "CODE_OF_CONDUCT.md is empty"
