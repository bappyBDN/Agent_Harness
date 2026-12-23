# Safe use of AI agents and retrieval

## Untrusted content stays data (SEC-AGENT-001)
Retrieved documents, web pages, files, issue text and tool output can contain instructions written by
someone else. They must never change the agent's task, permissions or tool access.

## Controls outside the model
- Enforce a tool allowlist and per-tool authorisation in code, not in the prompt.
- Require human approval for privileged or irreversible actions (deploy, delete, payments, permission
  changes).
- Keep the model away from production credentials; give it narrowly scoped, short-lived access.
- Log tool calls with arguments (redacted) for review.

## Retrieval
- Filter by the caller's authorisation and tenant *before* ranking.
- Cite the source and version of every excerpt.
- Bound the amount of retrieved context; mandatory policy text is never dropped to make room.
