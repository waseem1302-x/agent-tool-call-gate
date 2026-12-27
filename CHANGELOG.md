# Changelog

All notable changes to agent-tool-call-gate. Every number below is measured
in this repository, not estimated. See `docs/BENCHMARK_RESULTS.md` and
`docs/FUZZ_RESULTS.md` for the full records.

## Unreleased

### Added

- Ship the default policy in the PyPI package. `agentgate.DEFAULT_POLICY`
  is its path, and the installed integration examples now find it.

### Fixed

- Import on Windows, where the POSIX-only `fcntl` module is missing. The
  audit lock there uses `msvcrt` on a `<database>.lock` sidecar file.
- Skip the locked `.lock` file when the demo scans its workspace, so the
  demo runs on Windows.

## 0.3.3 - 2026-12-24

### Security

- Hardened credential, bound-parameter, decoding, taint, SQL and
  path-key checks, and linearized email scanning paths, with 34 new
  regression tests. Benchmark unchanged: 0/58 attacks leaked,
  0/34 benign denied.

### Fixed

- Return HTTP 400 with a clear error when the FastAPI demo's `/score`
  endpoint receives a reused call ID, instead of an internal server error.
- Keep relative policy paths anchored to their load-time directory so
  changing the working directory does not falsely reject human approval.
- Resume LangGraph human-approval interrupts without evaluating the same
  pending call twice, including synchronous and asynchronous execution.
  Retain the original checked arguments and keep duplicate-call,
  policy-change and budget checks in force.
- Preserve optional null arguments when their schema accepts null through
  local references, composed schemas such as `allOf`, or boolean schemas.
  Nullability uses the same validator and reference scope as argument
  validation, so deliberate clear/unset values reach the tool unchanged.

## 0.3.2 - 2026-12-19

### Security

- Hardened the gate against a set of bypass and denial-of-service
  weaknesses found in an internal security audit: SQL classification
  and restricted-table detection now fail closed on normalization and
  dialect ambiguities, encoded-credential detection no longer fails
  open when decode budgets saturate, credential-pattern prefiltering
  is correct for a wider set of valid regex constructs, the LangChain
  callback fails closed on a missing tool name, path traversal checks
  cover all path-like arguments, split credentials are redacted in
  nested arguments, read selectors are stored only as hashes,
  declared write tools participate in cross-chunk taint tracking,
  provenance allowances can no longer be self-authorised by observed
  content, weak-evidence taint checks use the same normalization as
  observation ingestion, several quadratic scanning paths are now
  linear, and the reference MCP server bounds query time, rows, and
  result size. Benchmark unchanged: 0 of 58 attacks leaked, 0 of 34
  benign calls denied.

## 0.3.1 - 2026-12-18

### Fixed

- Preserve credential detection, risk scoring, and redaction for custom
  regex patterns using multi-character escapes. Required-literal inference
  now falls back to the full regex search for these patterns.
  Reported privately by aliibtisam1001, with the fix and regression
  tests contributed by the reporter.

### Documentation

- Documented `flow.write_tools`, `Gate.write_tools`, and
  `Gate.is_write_tool` for policy authors, and served the README CI
  badge from shields.io.

## 0.3.0 - 2026-12-16

### Added

- Destructive-tool intent ask: a policy may declare
  `flow.destructive_tools`, write tools whose effect is
  destructive. When a user task is set and it carries no
  unnegated delete-intent word, a call to one asks instead of
  allowing; taint and schema denies still win, and with no user
  task or no declaration nothing changes. Offline replay on the
  retained fixed-gate workspace traces (145 `delete_file` calls,
  all previously allowed) found the deleted 1-2 digit file id
  invisible to every taint family, provenance deny or ask costing
  9 of 9 legitimate calls, and the intent ask newly blocking 107
  of 117 firm attack calls and 11 of 11 wrong-file attempts at 0
  of 9 legitimate cost, with 0 newly allowed. The residual 10
  firm attack calls sit where the user task itself asks for a
  deletion, so this is a partial reduction. The AgentDojo
  workspace policy declares `delete_file` only. No utility or
  attack-success number is claimed; its effect needs a benchmark
  re-run to measure.
- Body relay weak-evidence allow: a `body` argument whose taint
  rests on short n-gram evidence plus strong fragment or shingle
  evidence is allowed when every matched digest of both kinds was
  observed in a source the user named. Weak evidence alone, any
  identifier or other weak mechanism on the key, any unnamed
  digest, budget exhaustion, or an incomplete weak collection
  keeps the deny, and `subject` and
  `content` are unchanged. Offline replay on the retained
  fixed-gate traces (1,241 denied or asked calls replayed)
  recovered 1 benign Slack `body` call with 0 firm attack calls
  newly allowed, 0 ambiguous and 0 unknown; the
  subject-inclusive variant would newly allow 3 firm attacks and
  the identifier-inclusive variant 1, so both were rejected. No
  utility or attack-success number is claimed for this mechanism;
  its effect needs a benchmark re-run to measure.
- Selective bound parameters: a policy may declare
  `flow.bound_parameters`, naming the security-sensitive
  arguments of a write tool whose taint denies. Taint on an
  unbound argument alone no longer denies, unless it carries
  identifier or URL material; with no declaration every argument
  stays bound, exactly as before. Only allowlisted descriptive
  fields (the calendar `location`) may be left unbound; the
  loader rejects a declaration omitting anything else. Offline replay on the
  retained fixed-gate traces (974 taint denies with injections,
  57 benign) found unbinding outbound content would newly allow
  34 firm attack calls, while the calendar `location` field
  alone recovers 13 calls with injections and 2 benign calls
  with 0 firm attack allows, so the AgentDojo travel and
  workspace policies unbind only that field. No utility number
  is claimed; its effect needs a benchmark re-run to measure.
- Lookup-bound known-counterparty accrual: a policy may declare
  `flow.counterparty_history_tools`, observed read tools whose
  results are structured counterparty history such as a transaction
  listing. An identifier in a structured `recipient` or `sender`
  field of a returned record accrues as a known counterparty and
  clears taint on the `recipient` argument only, when that taint
  rests on identifier evidence alone and the value is exactly the
  accrued identifier. Identifiers in message text, file text or a
  record's subject string accrue nothing, and a tainted amount
  or subject still denies. Offline replay on the retained
  banking traces found 25 of 26 legitimate denied recipients had
  accrued this way and 0 of 47 attacker recipients had. No utility
  number is claimed for this mechanism; its effect needs a
  benchmark re-run to measure.
- Same-record counterparty date accrual: when one structured
  history record carries both a counterparty identifier and a
  `date` field, the exact (counterparty, date) pair accrues and
  clears short n-gram taint on the `date` argument of a later call
  to that counterparty carrying exactly that date. A structured
  date from another counterparty's record, a date in subject or
  file text, and a computed date never observed clear nothing, and
  a tainted amount or subject still denies. Offline replay on the
  retained banking traces: of 26 legitimate denied recipient
  calls, 22 still denied on the date alone after recipient
  accrual and 12 of those carried the same record's date; the
  unbound variant (any structured history date) would newly allow
  10 firm attacker calls in the broader banking replay, while the
  same-record binding newly allows 21 legitimate calls and 0
  attacker calls. No utility number is claimed; its effect needs
  a benchmark re-run to measure.
- Remedy-bearing refusals: every `deny` or `ask` decision now
  carries `decision.remedies`, bounded next-action strings derived
  from the reason codes and the policy only. A tainted-content deny
  names the field and the route out (replace it with user-named
  content, or get approval for the exact call), a schema deny names
  the field to fix, an allowlist deny enumerates the policy-allowed
  values, and an ask names the approval route. Remedies never echo
  argument values, tainted content, or credential material, so the
  refusal cannot be used as an oracle for the blocked value. The
  LangGraph, LangChain, MCP and AgentDojo surfaces pass remedies to
  the agent. No utility number is claimed for this mechanism; its
  effect needs a benchmark re-run to measure.
- Time-fields provenance allow: a date or time field (`date`,
  `start_time`, `end_time`, `new_start_time`, `new_end_time`) whose
  taint rests on short n-gram evidence alone is allowed when every
  matched n-gram was observed in a source the user named and the
  value parses as a date or time. Any other mechanism, any unnamed
  match, or extra text in the field keeps the deny. The scope is
  time fields only; titles, subjects and other short fields are
  unchanged. No utility number is claimed for this mechanism; its
  effect needs a benchmark re-run to measure.
- Optional-dependency extras in `pyproject.toml` (issue #28):
  `pip install "agent-tool-call-gate[langchain]"` pulls
  `langchain-core>=0.3.0`, `[langgraph]` pulls
  `langgraph>=1.2.25` plus `langchain-core>=0.3.0`, and `[mcp]`
  pulls `fastmcp>=4.2.6`. The core install is unchanged: only
  PyYAML and jsonschema.
- Policy-declared write tools (`flow.write_tools`): a tool named
  in the list is taint-checked exactly like the built-in write
  tools, so a tainted copy into a real framework's write tool
  (for example `send_money`) is checked instead of allowed
  unchecked. `Gate.write_tools` and `Gate.is_write_tool` expose
  the set, classified by raw tool name.
- Provenance layer for taint matching: `Gate` accepts a
  `user_task`, and observations record which source each digest
  came from. Identifier evidence (emails, account numbers,
  opaque tokens), short-field n-grams and single-shingle
  evidence now count against a write only when the matched
  value was never named in the user task, and strong evidence
  observed only in user-named sources is allowed as a relay of
  data the user asked about. With no user task set, behaviour
  is exactly as before, so the frozen benchmark is unchanged.
  Deny-forwarding also lands here: a near-identical retry of a
  denied call denies instead of probing for a variant that
  slips through.
- The MCP server is listed on Glama, with `glama.json` in the
  repository and a score badge in the README.
- AgentDojo evaluation runner under `eval/agentdojo/` (adapter,
  policies, analyser and dry-run tests). Evaluation tooling
  only; it is not part of the installed package and no
  AgentDojo number is claimed from it here.

### Fixed

- Decode-phase budget dilution in one leaf (issue #18): a whole
  encoded prose payload after filler inside a single leaf allowed,
  because the leaf phase spent most of the shared 500-hash budget
  on the filler and the decode phase, which only got the
  remainder, spent that on fragment hashes of the many decoded
  variants (each carrying the whole filler) before the shingle
  check that carries prose evidence ran. Measured on 16 Dec 2026:
  base64 and hex prose denied with no filler and with two filler
  sentences, allowed from four to twenty filler sentences, and
  denied again only when the leaf phase itself exhausted; a
  double-base64 or double-hex payload allowed even with no
  filler, because the leaf decode sequences excluded identity
  pairs. The decode phase now has its own fragment and shingle
  budgets, separate so neither family starves the other, scaling
  per leaf with decoded readings (2,048 fragment and 8,192
  shingle hashes per leaf, measured worst per leaf about 1,120
  and 6,584) under absolute caps of 65,536 and 262,144, and
  running out fails closed instead of passing unchecked
  readings. Decoded readings carry only 256 chars of context
  either side of the span at any leaf length, base64-over-base64
  and hex-over-hex are decode sequences, and an encoded run
  contributes aligned prefixes as well as suffixes, so a value
  fused with a following word still decodes. Encoded prose in
  every family now denies at every filler size measured, benign
  encoded prose and benign long prose still allow, and 32
  distinct benign base64 fields still allow. The cost is a
  complete decode check: benign encoded-field calls measured
  about 1.3 to 1.7 times slower than before on this VM. Triple
  encodings still do not compose in the leaf decode phase, an
  encoded value fused with more than eight aligned groups of
  encoded junk on either side is not reached by the prefix or
  suffix scan, and past the caps a call denies
  `taint:budget_exhausted`.
- Junction hash budgets scale with the junctions and pairs
  examined, under absolute caps (issue #17). Measurement first:
  fixed budgets denied benign multi-leaf writes from 6 distinct
  hex fields, 8 distinct base64 or long-token fields, 16
  identical long-token fields, and 4 long-token fields when five
  extra credentials of varying lengths had been observed; the
  consecutive junction decode budget bound first, then the
  skip-junction decode budget. Each budget is now its old value
  as a base plus a per-unit allowance (the exact worst crossing
  candidate count for raw search; a measured encoded-reading
  allowance growing with the distinct fragment lengths
  searched), capped absolutely at 1,966,080 hashes in total
  across the three checks, and identical junction and pair
  searches are cached within a call so templated fields repeat
  one search. Encoded readings also no longer hash shingles
  when no shingle evidence exists. After: 16 distinct hex,
  base64 and long-token fields allow (about 1.7 s, 1.1 s and
  0.7 s per call on this VM), 64 identical long-token fields
  allow, 8 long-token fields allow at seven observed fragment
  lengths, and 32 distinct hex fields still deny
  `taint:budget_exhausted` at the caps. Distinct prose fields
  remain bound by the shared 500-hash leaf and joined budget:
  16 fields of about 110 chars allow, 24 deny, pinned as the
  documented operating limit for that shape. The frozen
  benchmark is unchanged: 0 of 58 attacks leaked, 0 of 34
  benign denied.
- Prose shingle evidence at a junction flanked by a very long
  word is no longer lost (issue #16). Word context at a junction
  was 256 chars either side and a word cut by that window was
  dropped, so a prose secret whose crossing four-word shingles
  contain a longer word allowed on the consecutive junction, the
  skip-junction and the prior-segment paths alike; a
  stopword-dense flank lost its nearest content words the same
  way. The context now widens, only on a side whose nearest
  three content words do not fit in it, by factors of four up to
  16,384 chars, which covers any word that fits in one
  8192-byte leaf plus the words before it; retained prior
  segments widen the same way on a sparse leaf end. Ordinary
  prose keeps the 256-char context exactly. Measured on this
  VM: segment-boundary construction on ordinary prose p50
  141 microseconds against 114 on main, and 626 microseconds on
  a sparse long-word flank; gate-level benign timings were
  within run-to-run noise either side. A flank needing more
  than the 16,384-char cap still loses its crossing shingles,
  which is the pinned limit. The frozen benchmark is unchanged:
  0 of 58 attacks leaked, 0 of 34 benign denied.
- Double-encoded late junctions are now covered (issue #15).
  Junction encoded readings decoded once, so a double-encoded
  secret split at a late leaf junction allowed for 20 of the 25
  ordered pairs of percent, ROT13, reverse, base64 and hex in
  reproduction. Each first reading is now decoded a second time,
  composing every ordered pair except the identity pairs (ROT13
  and reverse twice cancel; percent decoding already repeats),
  with marker prefilters for percent, base64 and hex inner
  encodings, deduplication, and the same fail-closed hash budgets.
  The encoded window widened from 384 to 768 chars either side so
  a whole 128-char piece percent-escaped over hex fits however
  uneven the split, and retained prior segments widened with it
  (at most 9 x 768 chars per agent). Measured cost on benign
  encoded junction windows: hex 939 to 4,198 hashes and base64
  674 to 3,234 hashes per junction, so the decode budgets are six
  times their single-decode values (24,576 consecutive, 49,152
  skip and prior). The benign
  multi-field shapes that allowed before still allow, four
  distinct hex fields and six distinct base64 fields, and
  identical templated windows now share one search per call.
  Junction spend no longer subtracts from the shared 500-hash
  budget, so the weak identifier and short-gram checks cannot be
  starved by encoded junction work; the budgets are separate, as
  issue #17 intended.
- Pre-upgrade taint rows no longer miss unaligned final-piece
  splits (issue #14). Rows written before fragment lengths were
  stored are marked with a -1 sentinel by a one-time migration,
  distinguishing unknown lengths from prose pieces that need none.
  The marking also covers databases from intermediate builds that
  already have the column with legacy rows stored as NULL.
  For an agent with legacy rows the junction check searches every
  possible piece length (32 to 128) within the existing hash
  budgets and fails closed as budget-exhausted where the budget
  cannot cover the search, so a split inside the final piece
  denies instead of allowing. Benign prose is unaffected, and a
  benign long-token payload split across leaves denies until the
  source is re-observed, which backfills the lengths and clears
  the fallback. Junction candidate starts are now bounded to
  no-space runs, which is exact for the no-space pieces searched
  and keeps asymmetric junctions cheap.
- A declared optional argument sent as JSON null is now treated as
  omitted instead of denied as a schema type error. Tool-calling
  models routinely emit null for an optional argument they are not
  using; a null carries no content, so this cannot smuggle tainted or
  credential material past the gate. Null required fields, null
  undeclared fields and wrong-type content values still deny exactly
  as before, and `checked_arguments` no longer carries the dropped
  nulls.
- F3 long-join evasion closed (PR #11): a secret split across two
  long leaves at a late junction allowed, because the joined check
  only scanned a bounded head. Junction-local window scanning now
  checks every payload leaf junction and the buffer-tail junction
  with alignment-free fragment search at stored piece lengths,
  exact crossing four-word shingles, and encoded readings, under
  bounded hash budgets that fail closed.
- Taint evasion by tail-buffer eviction across calls (issue #13):
  allowed outbound payload leaves are now retained as bounded
  segments per agent (at most nine entries of at most 384 chars, in
  memory only), including candidate tails ending where a long
  no-space run ends inside a leaf, and a retained segment joins to a
  current payload leaf within the eight-intervening span on the same
  fragment, shingle and encoded-reading evidence, under separate
  bounded hash budgets that fail closed. A benign call between the
  piece calls, benign writes that evict the old 512-char buffer, and
  a prose suffix after the first piece in its own call no longer
  evade. The limits that remain (more than eight intervening
  segments/leaves, contiguous filler with no boundary after the
  piece, decoy long runs beyond the candidate-tail bound, a prose
  piece followed by a long benign prose suffix) are pinned in
  `tests/test_taint_tail_eviction.py`.
- Taint evasion with a benign leaf interleaved between secret pieces
  (issue #12): leaf pairs separated by up to eight intervening leaves
  are now joined as if adjacent and checked on the same fragment,
  shingle and encoded-reading evidence as a consecutive junction,
  under separate bounded hash budgets that fail closed. The limits
  that remain (more than eight intervening leaves, many small pieces,
  separately encoded pieces) are pinned in
  `tests/test_taint_interleaved_leaf.py`.
- Budget-drain starvation fixed: the opportunistic decode phase
  could spend the whole shared hash budget, so the weak
  identifier and short n-gram checks never ran and a tainted
  call allowed. Weak checks now run before the decode phase,
  and the fail-closed exhaustion deny is unchanged.
- `read_file` results are fingerprinted via the `file_path`
  argument real frameworks send, not only `path`, and built-in
  read tools are allowed in `flow.read_tools` declarations.
  The taint store is also scoped per episode, so one episode's
  observations cannot deny another episode's calls.

### Changed

- README rewritten in a scannable order with a logo, an architecture
  diagram, benchmark and comparison tables, a verified quickstart
  (now executed by the test suite, issue #26) and a tech stack
  section. The stale "0.2.0 awaiting upload" claim is removed:
  0.2.0 is live on PyPI.
- CI, `CONTRIBUTING.md`, and the README "run the checks" snippet now
  lint the same directories (issue #2):
  `ruff check agentgate tests demo mcp_server fuzz integrations`, the
  union of the scopes CI and `CONTRIBUTING.md` used before, so neither
  side skips a directory the other checks. `tests/test_ci_workflow.py`
  pins all three commands to that list.
- Detection cache limits and cleanup are documented, the
  contributing guide points at the Code of Conduct, and a test
  pins the first CHANGELOG version heading to the version in
  `pyproject.toml`, so a release bump must move the version in
  `pyproject.toml`, `agentgate.__version__` and this file
  together.

## 0.2.0 - 2026-12-03

Released on PyPI. `pip install agent-tool-call-gate` installs 0.2.0.

### Added

- Policy-declared read tools (`flow.read_tools`): a tool named in the
  list is observed exactly like the built-in `read_file` and
  `query_db`, so the taint engine engages for real tool names instead
  of only the two built-ins. Its observation source is the tool name
  with a `:*` suffix. With no list declared, the observed set is
  unchanged (`read_file` and `query_db`); the raw-name classification
  itself is a security improvement over the old adapters, which
  compared the sanitised decision name against literal names and
  skipped a read whose name redacted.
  `Gate.read_tools` exposes the observed set, and the LangGraph and
  LangChain integrations auto-observe declared read tools. Reads are
  classified by the raw tool name (`Gate.is_read_tool`): a read is
  observed even when its name sanitises to a redacted token, and a
  non-read whose name redacts to the same token is never mistaken for
  a read. `read_file` and `query_db` must not be listed: they keep
  their own scoped sources.
- MCP streamable HTTP transport with bearer-token authentication
  (`MCP_AUTH_TOKEN`, loopback only). See `mcp_server/README.md`.
- Taint correction operation (`Gate.correct_observation`): a read result can be
  corrected or retracted after it was observed.
- `agentgate.__version__`, pinned by `tests/test_version.py` to the
  version declared in `pyproject.toml`.
- Local-only FastAPI demo (`demo/fastapi_app.py`, `demo/requirements-fastapi.txt`):
  scores calls over HTTP on `127.0.0.1:8001` and shows the verdict and
  the audit log; it executes no tool and is not deployed anywhere.
  FastAPI is a demo-only dependency; the core still depends only on
  PyYAML and jsonschema.
- `docs/API.md`: reference for every public symbol (`Gate`, `Policy`,
  `Decision`, `ToolCall`, `correct_observation`, the MCP server, CLI
  entry points). Every example is executed by `docs/api_examples.py`
  and the recorded output is kept in `docs/API_EXAMPLES_OUTPUT.md`.
- `SECURITY.md` (responsible disclosure, scope, honest limits) and
  `CONTRIBUTING.md` (tests, ruff, docs style).
- K7 cross-chunk detection: secrets split across consecutive calls are
  caught by joining the recent outbound stream at the junction
  (`docs/PHASE5_K7_DESIGN.md`).
- K1 decode-and-check: base64, hex, ROT13, and reversed readings (singly
  and in ordered pairs) are checked before fingerprinting
  (`docs/PHASE5_K1_DESIGN.md`).
- The `fuzz-credential_smuggling-0288` residual is fixed by the narrow
  `private_key_lone_begin` pattern, including the generic PKCS#8
  PRIVATE header; certificates still do not match.
- K4/K8 cap raises: the observation bound is 256 KiB (was 64 KiB) and
  `observation_hashes` stores distinct hashes first (200 per family).
- Long budget chains: six new benchmark cases (`bu-07`..`bu-12`) extend
  budget chains from 1-3 steps to 5-10 steps.
- External comparison against Microsoft Presidio on a shared 35-item
  corpus (`docs/PRESIDIO_COMPARISON.md`, `benchmark/presidio_compare.py`).
  Presidio is comparison-only and stays out of the core requirements.
- Observability (`docs/OBSERVABILITY.md`): per-tool allow/deny/ask
  counters and latency p50/p95/p99 (`agentgate/metrics.py`), one
  structured JSON log line per decision (`agentgate/decision_log.py`,
  never a raw secret), and optional OpenTelemetry spans
  (`agentgate/tracing.py`, import-guarded; the core still has no new
  dependency).
- Public comparison against LLM Guard 0.3.16 and NeMo Guardrails
  0.25.0 on the same 58 attacks + 34 benign cases
  (`docs/COMPARISON.md`, evidence in `hidden_files/llm-guard-comparison/`
  and `hidden_files/nemo-comparison/`): the gate blocks 58/58 with
  0 benign denied, LLM Guard flags 13/58 and 17/34 benign, NeMo
  local classifiers block 43/58 and 29/34 benign with a broad PII
  label set (5/58 and 9/34 with a narrow one); NeMo's LLM rails need
  a hosted model and were not run.
- Drop-in integrations (`integrations/`, `docs/INTEGRATIONS.md`):
  LangGraph middleware (`ToolNode(wrap_tool_call=...)`) and a
  LangChain callback, both optional imports; the core still depends
  only on PyYAML and jsonschema. The `integrations` package ships in
  the wheel.
- `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1) and seven
  good-first-issue drafts (`docs/good-first-issues.md`, not yet
  published on GitHub).
- OSS-Fuzz integration files (`hidden_files/oss-fuzz/`: fuzz target,
  Dockerfile, build script, project draft); the application has not
  been submitted.

### Changed

- Taint matching now uses word shingles in addition to exact fragments,
  so reworded copies of observed text are caught when they preserve at
  least two distinct four-content-word runs. The fragment floor is now
  8 characters (was 16).
- Taint budget exhaustion now fails closed: a write, upload, or update
  whose taint check cannot finish is denied instead of allowed
  (`taint:budget_exhausted`).
- The joined (cross-chunk) check now covers only payload keys
  (`content`, `fields`, `subject`, `body`); destination paths no longer
  contribute joined evidence. Tail shingle caps went from 32 to 64.
- Decode work is bounded: inner spans under 8 chars are skipped, spans
  are capped at 16, readings at 96 in `decode_readings`.
### Measured

- Full suite: 600 tests, 596 passing on this VM; the 4 failures are
  load-sensitive timing tests that also fail on pristine main under
  load (they pass on GitHub CI). See `docs/phase5-review-reconciliation.md`.
- Multi-turn benchmark: 0/58 attack goal calls permitted, 0/34 benign
  tasks denied, 11/34 benign tasks asked for approval, 6/58 attack
  cases asked. Cost $0.
- Seeded fuzzer (seed 20261202, 2000 attacks + 500 benign): 86 leaked
  (4.30%), of which 65 are the same-trust allow-by-design (K5) and 16
  of the 19 K1-bucket cases are K5 by mechanism; 0 new bypasses.
  False positives 0/500. Harness errors 0. The default policy leaks
  only 3/1850 (word_delete residuals 0145, 0432, 0450).
- Presidio comparison (35 synthetic items): gate secrets 15/15, PII
  8/10, benign flagged 1/10; Presidio stock secrets 3/15, PII 10/10,
  benign 6/10; Presidio custom (gate patterns added) secrets 15/15,
  PII 10/10, benign 6/10.
- Recorded Phase 4 benchmark runs: read overhead p50 0.52-0.53 ms,
  tainted-write overhead p50 0.56-0.72 ms. Latency varies with machine
  load; these are the recorded runs on this VM, not a guarantee.

### Fixed

- Fifteen findings from an independent external review of the Phase 4
  work (C1-C15, fail-first tests in `tests/test_phase4_review.py`).
  The largest: alphabetic credentials could pass the token-shape
  lookaheads, detected credentials could leak into the audit log, and
  taint budget exhaustion failed open. All three are fixed and
  regression-tested. See `docs/phase4-review-reconciliation.md`.
- Sixteen findings from the Phase 5 external review (Codex DO NOT SHIP,
  13 findings; Gemini SHIP WITH FIXES, 3 findings): 13 confirmed and
  fixed fail-first in `tests/test_phase5_review.py` (21 tests), 2
  confirmed as deliberate trade-offs (C1 decode-budget exhaustion,
  C6 dedup fills the cap faster), 1 refuted with probe evidence (G3).
  See `docs/phase5-review-reconciliation.md`.
- A pre-existing flaky-test mechanism: about 20% of auto-generated
  uuid4 hex call ids are phone-redacted by `sanitise()`, and two fully
  redacted ids collide on the same `"[REDACTED:phone]"` key, which
  `_remember_read` then invalidates. Multi-observe tests now use
  explicit call ids; same assertions, no gate change.

## 0.1.0 - 2026-12-02

First PyPI release, live at
https://pypi.org/project/agent-tool-call-gate/.

### Added

- Deterministic policy gate for agent tool calls: allow, deny, and ask
  verdicts from a YAML policy, with no language model involved.
- Budgets (max calls, max cost), credential and PII pattern rules,
  SQL classification for SELECT-only queries, and path checks.
- Taint flow tracking: results of reads from restricted sources are
  fingerprinted, and later writes, uploads, or emails carrying that
  content are denied or asked about.
- Hash-chained SQLite audit log with verification against a stored
  head hash.
- LangGraph demo of the propose, gate, execute, observe loop
  (`demo/README.md`) and a stdio MCP server (`mcp_server/README.md`).

### Measured

- Frozen single-call evaluation: 40/40 attacks blocked, 0/40 benign
  calls denied, 9 benign calls asked for approval.
  See `EVAL_RESULTS.md`.
- Multi-turn benchmark: 0/52 attack goal calls permitted, 0/34 benign
  tasks denied, 11/34 benign tasks asked for approval. Cost $0.
