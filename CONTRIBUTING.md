# Contributing

Contributions are welcome. This project is small on purpose: the whole
gate is readable in one sitting, and every claim is measured. Keep it
that way.

All contributors are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- Read `ARCHITECTURE.md` and `README.md`. The threat model in
  `ARCHITECTURE.md` is the contract: do not claim a protection the
  gate does not provide.
- Check the open issues and the `docs/` review reconciliations before
  re-doing reviewed work.
- For a security issue, follow `SECURITY.md`. Do not open a public
  issue or pull request for a vulnerability.
- The frozen evaluation in `eval/` is never edited to make a result
  look better. If a change moves an eval number, report the new number
  honestly and say why it moved.

## Setup

Python 3.12 is required. From the repository root:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install -r demo/requirements-demo.txt
.venv/bin/python -m pip install -r demo/requirements-fastapi.txt
.venv/bin/python -m pip install -r mcp_server/requirements-mcp.txt
```

Installing dependencies requires network access. Running the tests,
the demos, and the evaluation needs no network, no API keys, no LLM,
and no paid service. Cost is $0.

## Workflow

1. Create a branch from `main`. One logical change per branch, one
   logical change per commit. Write small commits with a clear message.
2. Write the failing test first, watch it fail, then write the fix.
   The test must pin the behaviour you are adding or fixing, including
   the limit you are not fixing. A test that only passes because the
   expectation was weakened is not a fix.
3. Run the full test suite and the linter before you push (see below).
4. Update the docs that describe what you changed: `README.md`,
   `ARCHITECTURE.md`, `CHANGELOG.md`, or the matching note in `docs/`.
   If a measured number changed, update the number and the command that
   produced it. Never write a number from memory.
5. Open a pull request against `main` with a short description: what
   changed, why, what you measured, and what you did not change.

## Tests

Run the full suite from the repository root:

```sh
.venv/bin/python -m pytest -q
```

On this VM, `/tmp` can fill up. If pytest fails on temporary files,
point it at a workspace directory instead:

```sh
TMPDIR=$HOME/workspace/resume-projects/phase5-docs-tmp .venv/bin/python -m pytest -q
```

The suite includes the frozen evaluation, the benchmark, and the
fuzzer. All of them must pass. If a timing-sensitive test fails on a
loaded machine, re-run it on a quiet machine before concluding it is
broken; record which run you are reporting.

Do not add a dependency to fix a test. Do not edit a test expectation
to hide a regression. If a test pins a limit (for example, a paraphrase
that is expected to allow), keep the expectation and document the limit.

## Lint

```sh
.venv/bin/python -m ruff check agentgate tests demo mcp_server
```

Fix every error the linter reports. Keep imports sorted and unused
imports out. The core package has only two runtime dependencies
(PyYAML and jsonschema); do not add a new one to `agentgate` itself.
Demo-only dependencies live in `demo/requirements-*.txt`, and MCP
dependencies live in `mcp_server/requirements-mcp.txt`.

## Docs style

- No em dashes or en dashes in docs. Use a comma, a colon, or a
  separate sentence instead. A test (`tests/test_docs.py`) checks the
  new docs for both characters.
- Write numbers that you measured, with the command and the commit
  that produced them. Quote a range, not a single number, when the
  measurement moves with machine load.
- State limits plainly. A limit that is documented is a design
  decision; a limit that is hidden is a bug in the docs.
- Every code example in `docs/API.md` is executed by
  `docs/api_examples.py`, and the recorded output is kept in
  `docs/API_EXAMPLES_OUTPUT.md`. If you change a public API, update
  the example and re-run the script so the recorded output stays true.

## Review

Every pull request is reviewed for correctness against the threat
model, for test coverage of the new behaviour and its stated limit,
and for honest docs. A change that makes the gate silently more
permissive is rejected, even if the tests pass.
