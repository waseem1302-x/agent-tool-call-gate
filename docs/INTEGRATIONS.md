# Optional integrations

The integrations use the same Gate and policy as the rest of the project. They
deny calls blocked by policy and require approval for `ask` decisions. Allowed
`read_file`, `query_db`, and `flow.read_tools` results are observed for taint
tracking. Reads are classified by the raw tool name, never the sanitised one:
two distinct tools can sanitise to the same token, so a non-read whose name
redacts like a read's is never observed or retained as a pending read.

- LangGraph: `node = gated_tool_node(gate, tools, on_ask=lambda decision: True)`
- LangChain: `handler = GateCallbackHandler(gate, on_ask=lambda decision: True)`

Import either API from `integrations`. Pass the handler in a tool's
`config={"callbacks": [handler]}`. A hook may return `False`, `True`, or an
approver name. Without an approving hook, calls requiring approval are blocked.
The async LangGraph wrapper also accepts an async approval hook. For direct
ToolNode construction use `gate_wrap_tool_call` and `gate_awrap_tool_call`.

Importing `integrations`, `integrations.langgraph`, or `integrations.langchain`
does not import either framework. Install optional packages when needed with
`pip install "agent-tool-call-gate[langgraph]"` or
`pip install "agent-tool-call-gate[langchain]"`. The LangChain handler
sets `raise_error = True`: otherwise the callback manager logs and swallows
exceptions, allowing a blocked tool to run.

Run the deterministic, offline example from the repository root:
`python integrations/examples/langgraph_gated_tools.py` or
`python integrations/examples/langchain_gated_tools.py`.

Framework workers share a serialized audit connection for each Gate through
these adapters. Create an adapter on the thread that created the Gate, and do
not use the Gate directly while adapter calls are in progress. Parallel tool
calls may be evaluated before a concurrent read finishes and is observed; run
dependent reads and writes in separate graph steps. The LangGraph wrapper passes
the gate's checked arguments to the tool. LangChain callbacks cannot replace
tool inputs, so tools must ensure their executed arguments match the gate's
checked arguments, especially for normalized paths.

## Limits and contracts (Phase 6 review)

- **Resumable LangGraph approval.** An `on_ask` hook may call LangGraph's
  `interrupt()` to pause for human input. Resume the same checkpoint thread
  with `Command(resume=...)`. The same live adapter and Gate retain the
  pending decision and checked arguments, so replay does not evaluate the
  call ID twice. `gated_tool_node` shares this state between sync and async
  invocations. A changed call, another task or thread, and a completed call
  cannot reuse the saved approval. Policy and budget checks still run when
  approval resolves. At most 256 interrupted approvals are retained per
  adapter; older entries are dropped and cannot resume. Recreating the
  adapter or Gate also loses this in-memory resume state. Interrupts inside
  tool execution are outside this approval-hook support.
- **Approval hooks.** A hook must return `False`, `True`, or an
  approver name (a non-empty string). Any other value, however truthy
  (a dict such as `{"approved": False}`, the integer `1`, a non-empty
  list), is treated as not approved and the call is blocked. The
  LangGraph wrapper snapshots the checked arguments before the hook
  runs, so a hook that mutates the decision cannot change what
  executes.
- **LangChain cannot substitute inputs.** The callback can only block
  a call, never replace its arguments: the tool always runs with the
  arguments the caller passed to `invoke()`. If the app's own code
  mutates those arguments after evaluation (including inside its own
  approval hook), the mutated arguments execute; that is the caller's
  responsibility, per the gate's contract that the caller must execute
  exactly the arguments that were checked. A tool invoked with a bare
  string (a single-argument tool) is blocked outright: the callback
  cannot see the real argument, so it fails closed instead of
  evaluating `{}` while the tool receives the real input.
- **Read results are observed as text.** The adapters extract text
  from a plain string result and from content blocks
  (`{"type": "text", "text": ...}`). A LangGraph read result with no
  extractable text (image-only blocks) is withheld: the wrapper
  returns an error instead of the result, because the gate cannot
  fingerprint it and handing it to the agent would silently drop the
  taint a later write depends on. A LangChain result with no
  extractable text cannot be withheld (a callback cannot replace the
  result), so it is returned unobserved; that is a documented
  residual. A non-message result (for example a LangGraph `Command`)
  is passed through unobserved in both adapters.
- **Retained state is bounded and redacted.** `GateCallbackHandler`
  keeps at most 256 past decisions, and each retained copy carries
  the redacted arguments, never the raw checked arguments (which can
  hold a live credential). At most 1024 read results may wait for
  their `on_tool_end`; past that the oldest is dropped. The drop only
  matters when a run's `on_tool_error` is never dispatched (a sibling
  callback failed in `on_tool_start` while the tool body also
  failed); dropping the oldest entry then loses that read's taint,
  which is the documented price of the bound.
- **Control-character-only call ids are distinct.** Two such ids used
  to share the `invalid` identity, so the second read overwrote the
  first and its observation failed silently. Each now hashes to its
  own identity, so both observations land.
