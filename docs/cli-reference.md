# `harness` command reference

`harness` is the local UESH runtime used by developers, coding agents and CI. Run `harness <command> --help` for
the same information in your terminal. A test (`tests/cli/test_cli_docs.py`) fails if a flag documented here is
missing from `--help`, or a flag in `--help` is missing here.

Exit codes for `check`: `0` PASS or WARN, `2` BLOCKED, `3` INCOMPLETE, `4` configuration or verification error
(`1` with `--fail-on-warn` and a WARN gate). Other commands exit `0` on success and non-zero on error.

## Setting up

### `harness setup`

Set up a project in one step: config, verified policy, agent instructions and the Claude Code skill. Safe to run
again; `--update` moves to the newest release.

| Flag | Meaning |
|---|---|
| `--source` | Policy registry: https git URL or local path (remembered for your next projects) |
| `--trusted-key` | Release public key from your admin (remembered) |
| `--agents` | Comma-separated agent keys (default: every agent in the release) |
| `--packs` | Comma-separated pack keys (default: every pack those agents use) |
| `--adapter` | Comma-separated: claude-code, codex, cursor, copilot (default: detected) |
| `--update` / `--no-update` | Move to the newest published release |
| `--force` / `--no-force` | Replace agent files that exist but are not UESH-managed |
| `--path` | Project root (default `.`) |
| `--remember` / `--no-remember` | Remember `--source` and `--trusted-key` for new projects |

### `harness init`

Create `harness.yaml` (never overwrites) with detected, unconfirmed stack facts.

| Flag | Meaning |
|---|---|
| `--key` | Project key, e.g. `demo-saas` (required) |
| `--source` | Policy registry: https URL or local path (required) |
| `--trusted-key` | Release public key (base64) from your admin (required) |
| `--packs` | Comma-separated pack keys in addition to the baseline |
| `--adapter` | Comma-separated: codex, claude-code, cursor, copilot (default codex) |
| `--agents` | Comma-separated agent keys from the release (default security-agent) |
| `--path` | Project root (default `.`) |

### `harness detect`

Show stack facts inferred from manifests (never executes project code).

| Flag | Meaning |
|---|---|
| `--write` / `--no-write` | Fill only facts that are currently unset |

### `harness sync`

Fetch, verify (signature and hashes) and atomically activate a pinned release.

| Flag | Meaning |
|---|---|
| `--release` | Release key to pin |
| `--latest` / `--no-latest` | Pin the newest published release |

### `harness status`

Show the pinned release, cache verification, policy age, adapter drift and the last run. No flags.

### `harness doctor`

Check tools, versions, cache and configuration. Lists gitleaks, semgrep, bandit (exit `1` if any is missing),
pip-audit and npm (needed by SEC-DEP-001 when dependency manifests change), the agent runners (and whether their
command line was verified against a real install), and whether the no-network agent mode can be enforced on this
host.
No flags.

## Planning and checking

### `harness plan`

Produce the applicable directives, required checks and budgeted guide excerpts for a task.

| Flag | Meaning |
|---|---|
| `--task` | What you are about to change (required) |
| `--agent` | Enabled agent key (default: the first) |
| `--type` | Task type (inferred from the task text if omitted) |
| `--stage` | Stage (default `plan`) |
| `--paths` | Comma-separated paths you expect to touch |

### `harness check`

Run the trusted checks bound to applicable rules and compute the gate. The gate comes only from deterministic
checks. `--ai-review` adds an advisory opinion to the report afterwards; it never changes the gate or the exit code.

| Flag | Meaning |
|---|---|
| `--all` | Scan all tracked files instead of changes |
| `--base` | CI: diff against this ref (e.g. `origin/main`) |
| `--stage` | Stage (default `review`) |
| `--type` | Task type |
| `--format` | `text` or `json` |
| `--fail-on-warn` / `--no-fail-on-warn` | Exit `1` on a WARN gate |
| `--ignore-attestations` / `--no-ignore-attestations` | CI: ignore `harness attest` records; human review must come from the pull request approval |
| `--ai-review` | Advisory AI review after the gate with a local agent CLI: `claude` or `codex` |
| `--network` | Agent network mode: `none` (default; enforced with a Linux network namespace, otherwise the review is refused) or `allow` (also needs `agent.remote_model_allowed: true`) |
| `--max-input-tokens` | AI review: packet size cap (estimated tokens) |
| `--max-output-tokens` | AI review: reply size cap |
| `--max-cost-usd` | AI review: spending cap in USD |
| `--agent-timeout` | AI review: wall-clock cap in seconds |
| `--max-diff-kb` | AI review: diff size limit in KiB (default 200) |

Examples:

```
harness check                                   # the working-tree changes
harness check --all --format json               # everything tracked, machine-readable
harness check --base origin/main --ignore-attestations          # CI on a pull request
harness check --ai-review claude --network allow --max-cost-usd 0.20
```

### `harness attest RULE_ID`

Record a human review attestation for a rule on the *current* diff (any change invalidates it).

| Flag | Meaning |
|---|---|
| `--reviewer` | Who reviewed (required) |
| `--note` | What was reviewed (required) |

### `harness review`

Write a bounded, local-only review packet (`.harness/review/packet.md`). With `--run`, also get an advisory review
from a local agent CLI; the result goes to `.harness/review/result.json` and `session.db`. Without `--run` nothing
leaves the machine.

| Flag | Meaning |
|---|---|
| `--max-diff-kb` | Diff size limit in KiB (default 200) |
| `--agent` | Enabled agent key whose instructions head the packet (default: the first) |
| `--run` | Run the packet through a local agent CLI: `claude` or `codex` (advisory; never changes the gate) |
| `--network` | `none` (default) or `allow`; see `check` |
| `--max-input-tokens` | Packet size cap (estimated tokens) |
| `--max-output-tokens` | Reply size cap |
| `--max-cost-usd` | Spending cap in USD |
| `--agent-timeout` | Wall-clock cap in seconds |
| `--format` | `text` or `json` (with `--run`) |

Examples:

```
harness review                                  # packet only, for your own coding agent
harness review --run claude --network allow --max-cost-usd 0.10 --agent-timeout 120
```

### `harness report`

Print the latest (or a given) local evidence report.

| Flag | Meaning |
|---|---|
| `--format` | `markdown` or `json` |
| `--run` | Run id, e.g. `run_20261227T101500_ab12cd` (default: the latest) |

## Rules, agents and releases

### `harness rules list`

Show rule IDs, versions, severity and why each does or does not apply.

| Flag | Meaning |
|---|---|
| `--stage` | Stage (default `implement`) |
| `--type` | Task type |
| `--all` | Include rules that do not apply |

### `harness adapters install`

Generate or refresh the UESH-managed sections for the configured agents.

| Flag | Meaning |
|---|---|
| `--dry-run` / `--no-dry-run` | Show what would change |
| `--force` / `--no-force` | Replace files that exist but are not UESH-managed |

### `harness adapters uninstall`

Remove UESH-managed sections and files only; unrelated content is left untouched.

### `harness adapters status`

Detect local edits to managed instruction blocks.

### `harness verify-release PATH`

CI: verify a policy-registry checkout (signature, hashes, file allowlist, schema, references).

| Flag | Meaning |
|---|---|
| `--key` | Trusted public key (repeatable, required) |

## Environment variables

| Variable | Effect |
|---|---|
| `UESH_TRUSTED_KEYS` | CI trust root: replaces `trusted_keys` from `harness.yaml`, and makes `harness.yaml` scanner paths ignored |
| `UESH_TOOLS_DIR` | Absolute folder searched for scanners (`bin/`, `venv/Scripts/`, `venv/bin/`) before `PATH` |
| `UESH_AGENT_CLAUDE_BIN`, `UESH_AGENT_CODEX_BIN` | Absolute path of the agent CLI for `--ai-review` / `--run` |
| `UESH_ONLINE_TESTS` | Test suite only: `1` runs the live pip-audit / npm audit tests |
