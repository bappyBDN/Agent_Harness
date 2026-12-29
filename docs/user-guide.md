# UESH user guide (local harness)

This guide is for developers using `harness` in a project. The full flag list is in
[cli-reference.md](cli-reference.md); running the control plane is covered in [operations.md](operations.md).

## 1. What a result means

`harness check` runs the deterministic checks bound to the rules that apply to your change, then computes a gate.

| Gate | Exit | Meaning |
|---|---|---|
| PASS | 0 | Every applicable required check ran successfully, with no unresolved blocking finding |
| WARN | 0 | Only warn-level findings (`--fail-on-warn` makes this exit 1) |
| INCOMPLETE | 3 | A required check did not run or errored, a review is pending, or part of the scope could not be checked |
| BLOCKED | 2 | A confirmed blocking finding |

Each check reports one of these states. **Only PASS counts as verified; nothing else is ever shown as PASS.**

| Check state | Meaning | Effect on a required check |
|---|---|---|
| PASS | The tool ran, its output was parsed, no matching finding | none |
| FAIL | The tool ran and reported findings (or tests failed) | WARN / INCOMPLETE / BLOCKED by the rule's mode and severity |
| NOT_RUN | The tool is missing, or the input is something it cannot read | INCOMPLETE |
| CHECK_ERROR | The tool crashed, timed out, was offline, or printed something unparsable | INCOMPLETE |
| NO_TARGETS | Nothing in scope for this check (e.g. no JS files changed) | none, but the rule is not counted as verified |
| PENDING_REVIEW | A human attestation is missing | INCOMPLETE |

A rule that passed without any check actually running is shown as **UNVERIFIED**, never PASS.

## 2. Dependency audits (SEC-DEP-001)

SEC-DEP-001 ("Locked, reviewed dependencies") is in the security baseline. Two validators check it whenever a
dependency manifest is in the checked scope:

| Validator | Reads | Command (fixed in code) |
|---|---|---|
| `pip-audit.python` | `requirements*.txt` next to any changed Python manifest | `pip-audit -r FILE --disable-pip --no-deps --format json` |
| `npm-audit.node` | `package-lock.json` / `npm-shrinkwrap.json` next to any changed Node manifest | `npm audit --json --package-lock-only` |

Neither installs anything or runs package scripts. The files are copied to a private temporary folder first:
only the requirements files, or only `package.json` with its lockfile. A project's `.npmrc` or `pip.conf` is
never used, so a pull request cannot point the audit at its own registry.

**Setup**

- pip-audit: `pip install pip-audit==2.10.1` (into the harness's `.tools/venv`, or anywhere on `PATH`).
- npm: Node.js 18+ (npm 7+ is needed to read lockfile v2/v3).
- Check with `harness doctor`.

**What you will see**

| Situation | State |
|---|---|
| Known vulnerabilities | FAIL, with one finding per package and advisory (`PYSEC-…`, `GHSA-…`) and the fixed version |
| No known vulnerabilities in every audited file | PASS |
| No dependency manifest in scope | NO_TARGETS |
| `package.json` declares dependencies but no lockfile is committed | FAIL (`missing-lockfile`), even without npm |
| Unpinned requirements (`requests>=2`) | CHECK_ERROR: pin exact versions (pip-compile, `uv export`, `poetry export`) |
| `poetry.lock`, `uv.lock`, `Pipfile.lock`, `yarn.lock`, `pnpm-lock.yaml`, or `pyproject.toml` dependencies without a pinned requirements file | NOT_RUN ("not audited"): export a requirements file or use npm's lockfile |
| A dependency pip-audit could not look up (private package) | CHECK_ERROR, naming the package |
| Offline, blocked or rate-limited | CHECK_ERROR ("could not reach the advisory service") |
| Tool missing | NOT_RUN |

If one manifest is audited and another cannot be, the audit is reported as incomplete, never as a clean PASS.
Findings from the files that were audited are still shown.

SEC-DEP-001 is in `review` mode: findings make the gate INCOMPLETE until someone reviews them, fixes them, or
records an approved exception in the control plane. The npm binding reports advisories of every severity by
default; an admin can raise `min_severity` (`low`, `moderate`, `high`, `critical`) or set `omit_dev` in the rule's
binding.

**Offline and air-gapped use.** Both tools query online advisory databases (PyPI's, and the npm registry's),
so they cannot vouch for anything offline, and an offline run is CHECK_ERROR by design. Behind a proxy or a
TLS-inspecting gateway, set `HTTPS_PROXY` / `NO_PROXY` and `REQUESTS_CA_BUNDLE` / `NODE_EXTRA_CA_CERTS`; these
are passed through to the audits. A fully air-gapped network needs an internal registry mirror. Point npm at it
in your *user* npm config (`~/.npmrc`; project `.npmrc` files are ignored). The harness does not ship an offline
vulnerability database.

## 3. JavaScript and TypeScript rules

`semgrep.local` runs the bundled `uesh-js-security` ruleset on `.js .jsx .ts .tsx .mjs .cjs` files, offline. Each
rule is bound to a UESH rule:

| Semgrep rule | UESH rule | Catches |
|---|---|---|
| `uesh.js.eval` | SEC-INJ-003 | `eval(x)`, `new Function(...)` with non-constant code |
| `uesh.js.string-timer` | SEC-INJ-003 | `setTimeout("…" + x)`, `setInterval(\`…${x}\`)` |
| `uesh.js.vm-code` | SEC-INJ-003 | `vm.runInNewContext / runInThisContext / new vm.Script` with non-constant code |
| `uesh.js.raw-html-sink` | SEC-XSS-001 | `innerHTML`, `outerHTML`, `+=` on innerHTML, `srcdoc`, `document.write`, `insertAdjacentHTML`, `createContextualFragment` |
| `uesh.js.react-dangerous-html` | SEC-XSS-001 | `dangerouslySetInnerHTML` |
| `uesh.js.jquery-html` | SEC-XSS-001 | `$(…).html/append/prepend/…(x)` with a non-constant value |
| `uesh.js.angular-bypass-sanitizer` | SEC-XSS-001 | `bypassSecurityTrustHtml/Script/Style/Url/ResourceUrl(x)` |
| `uesh.js.sql-injection` | SEC-INJ-001 | SQL built with templates or `+` in `query/execute/run/...`, any built string in `raw/whereRaw/$queryRawUnsafe/...` |
| `uesh.js.nosql-injection` | SEC-INJ-001 | `req.body` / `req.query` used as a MongoDB filter, or `$where` code |
| `uesh.js.command-injection` | SEC-INJ-002 | `child_process.exec/execSync` with a built command, `spawn/execFile` with `shell: true` |
| `uesh.js.prototype-pollution` | SEC-PROTO-001 | Assignments through keys from `for…in` / `Object.keys` / `Object.entries` without a `__proto__` guard |
| `uesh.js.prototype-pollution-merge` | SEC-PROTO-001 | `_.merge/_.set/defaultsDeep/...` with request data or `JSON.parse`, `$.extend(true, …)` |
| `uesh.js.tls-verify-disabled` | SEC-TLS-001 | `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED = "0"` |
| `uesh.js.weak-hash` | SEC-CRYPTO-001 | `createHash("md5"/"sha1")`, `createHmac("md5")` |
| `uesh.js.math-random-token` | SEC-CRYPTO-002 | Secret-looking values from `Math.random()` |

SEC-PROTO-001 (prototype pollution) is a new baseline rule that applies to JavaScript and TypeScript projects.
Projects that installed earlier receive the new rule and bindings as curated updates
("Updates to shipped content" in [operations.md](operations.md#first-steps-in-the-panel)), and they reach projects with the next approved release.

**Reading a finding.** Each finding names the UESH rule, the file and line, and the Semgrep rule id
(e.g. `[uesh.js.sql-injection]`).

- **Fix the code** the way the message says: bound parameters, `textContent`, `execFile` with an argument array,
  a key guard, or `Object.create(null)`.
- **A false positive** is accepted only through a governed exception in the control plane. It is scoped,
  approved by someone else and expires. Inline `// nosemgrep` comments are ignored on purpose.
- **A clean result** means none of these patterns matched. It is not proof that the code is safe: pattern rules
  cannot follow data across files.

## 4. Advisory AI review (AgentRunner)

The gate comes only from deterministic checks. An AI review is a second opinion for a human: it is stored and
shown, but **it can never change the gate or the exit code**, and every stored result carries
`authoritative: false`.

```
harness review                                    # write .harness/review/packet.md only; nothing is sent
harness review --run claude --network allow       # also run it through the local claude CLI
harness check --ai-review claude --network allow  # gate first, then an advisory review in the same report
```

**Runners.** The command lines are fixed in code. An admin, the panel or `harness.yaml` cannot change them.

| Runner | Status | What it runs |
|---|---|---|
| `claude` | Checked against Claude Code 2.1.358's own `--help` | `claude -p --output-format json --tools "" --safe-mode --strict-mcp-config --no-session-persistence --max-budget-usd <cap>`, with `CLAUDE_CODE_MAX_OUTPUT_TOKENS=<cap>` |
| `codex` | **Not verified** (codex was not installed where this was written) | `codex exec --sandbox read-only --skip-git-repo-check -` |

For `claude`, that means:
- no tools at all (it cannot read files, run commands or browse);
- none of your customisations: no CLAUDE.md, hooks, plugins or MCP servers;
- no saved session;
- a spending cap enforced by the CLI itself.

Both runners get the packet on stdin and start in an empty temporary folder, with only their own login
variables. Set `UESH_AGENT_CLAUDE_BIN` / `UESH_AGENT_CODEX_BIN` to an absolute path to choose the binary.

**Budgets.** Defaults come from `harness.yaml`, flags override them, and everything is clamped to ceilings in
code (a pull request's `harness.yaml` cannot raise them):

```yaml
agent:
  remote_model_allowed: false     # must be true (and --network allow given) to send code to a hosted model
  review:
    runner: claude                # informational default; the flag chooses the runner
    max_input_tokens: 24000       # ceiling 200000; estimated as characters / 4, before anything is sent
    max_output_tokens: 4000       # ceiling 32000
    max_cost_usd: 0.50            # ceiling 5.00
    timeout_seconds: 300          # ceiling 1800
```

| Limit | How it is enforced | On overrun |
|---|---|---|
| Input | Packet estimate checked before starting | NOT_RUN, nothing sent (lower `--max-diff-kb`) |
| Time | Wall-clock timer; the whole process tree is killed | CHECK_ERROR |
| Output | Byte cap on the CLI's output (process killed); the provider-reported output tokens are checked again | CHECK_ERROR, reply discarded |
| Cost | `claude`: the CLI's own `--max-budget-usd`, and the reported cost is checked again. `codex`: no cost is reported, so it is bounded only by the input and output caps | CHECK_ERROR, reply discarded |

The input cap applies to the packet. The agent CLI adds its own system prompt, which appears in the
provider-reported input tokens and in the cost.

**Network.**

- `--network none` (the default) runs the agent in a Linux network namespace (`unshare --user --net`): it has no
  network at all. That only suits an agent that needs none; a hosted model cannot be reached that way.
- Where isolation cannot be set up (Windows, macOS, or Linux without unprivileged user namespaces, e.g. some
  hardened distributions and CI images), the review is **refused** (NOT_RUN) rather than run with network access.
- `--network allow` is for hosted models. It also needs `agent.remote_model_allowed: true`, so the project must
  agree that its code may leave the machine.

**Before anything is sent**, the packet is scanned with the pinned gitleaks. If it may contain a secret, or
gitleaks cannot run, nothing is sent (NOT_RUN). Fix SEC-SECRET-001 findings first.

**AI review states**

| State | Meaning |
|---|---|
| ADVISORY_PASS | The agent ran within budget, replied in the required JSON format and raised nothing |
| ADVISORY_WARN | The agent ran within budget and raised concerns (advisory; shown separately from findings) |
| CHECK_ERROR | The agent started but failed, timed out, overspent, or replied in any other format |
| NOT_RUN | Not requested, not installed, refused by a pre-flight check (network, budget, secrets); nothing was sent |

**What is stored.** `.harness/session.db` (local only, git-ignored) gets one `agent_runs` row per review:
runner and version, status, network mode, the parsed and scrubbed concerns, budget, duration, and token and cost
figures labelled `provider_reported` or `estimate_chars_div_4`. Never the packet, the raw reply or any
environment variable. `authoritative` is fixed at 0 by a database constraint.

## 5. Windows, macOS and Linux

| Topic | Linux | Windows | macOS |
|---|---|---|---|
| `--network none` for AI review | Supported if `unshare` works for unprivileged users | Refused (NOT_RUN) | Refused (NOT_RUN) |
| Killing an over-budget agent | Process group (`killpg`) | `taskkill /T /F` | Process group |
| npm | `npm` | `npm.cmd` (run with fixed arguments only) | `npm` |
| Scanners in `.tools` | `.tools/venv/bin`, `.tools/bin` | `.tools\venv\Scripts`, `.tools\bin` | as Linux |

## 6. Where scanners come from

In order:

1. `tools:` in `harness.yaml`. The path must be absolute and outside the project.
2. `UESH_TOOLS_DIR`.
3. The harness's own `.tools/` folder.
4. `PATH`.

A scanner is never taken from the project being checked. In CI (`UESH_TRUSTED_KEYS` set), the scanner paths in
`harness.yaml` are ignored entirely, because that file comes from the pull request.

## 7. Audit checklist rules (added 2026-12-29)

These rules map a full-stack security audit checklist onto checks. "Automatic" means a deterministic check runs;
"needs tests" means the rule is verified only when the project declares the named suite in `harness.yaml`
`test_suites` (otherwise it is shown as UNVERIFIED, never as passed); "guidance" means review only.

| Checklist control | UESH rule | Mode / severity | How it is checked |
|---|---|---|---|
| No plain-text password storage | SEC-CRYPTO-003 (+ SEC-CRYPTO-001) | block / critical | Automatic: `password_plain`-style fields, `user.password = body.password` (Python, JS/TS) |
| Strong password policy (12+) | SEC-AUTHN-002 | block / high | Automatic: `min_length` / `.min()` / `minlength` / `len(pw) < n` below 12, Django `MinimumLengthValidator` below 12; login forms are not flagged |
| Session lifecycle and cookie flags | SEC-SESSION-001 | block / high | Automatic: Python `set_cookie` and Express `res.cookie` without explicit flags |
| Brute force and enumeration | SEC-AUTHN-001 | review / high | Guidance |
| Fail-closed default permissions | SEC-AUTHZ-002 | block / critical | Automatic: `if not user.permissions: return True`, `perms.get(page, True)`, `?? true` |
| Function-level authorisation (BFLA) | SEC-AUTHZ-003 | review / critical | Needs tests: `function-authorization` |
| Read-only vs write | SEC-AUTHZ-004 | review / high | Needs tests: `read-only-access` |
| Tenant / SBU isolation | SEC-TENANT-001 | block / critical | Needs tests: `tenant-isolation` (required) |
| Shared master data | SEC-AUTHZ-005 | review / high | Needs tests: `shared-data-access` |
| Authenticated by default | SEC-AUTHN-003 | review / critical | Needs tests: `route-authentication` |
| Segregation of duties | SEC-BIZ-001 | review / high | Needs tests: `segregation-of-duties` |
| Post-approval immutability | SEC-BIZ-002 | review / high | Needs tests: `approval-immutability` |
| Zip / spreadsheet bombs | SEC-UPLOAD-002 | warn / medium | Automatic: `extractall` without a size check, `load_workbook` without `read_only=True`, adm-zip `extractAllTo`, `XLSX.read` without `sheetRows` |
| Formula injection in exports | SEC-CSV-001 | review / medium | Guidance (no reliable pattern) |
| Stored link / HTML injection | SEC-XSS-002, SEC-XSS-001 | block / high | Automatic: Bandit B308/B701/B703, `Markup(x)` / `mark_safe(x)`; JS sinks via SEC-XSS-001 |
| Safe template rendering | SEC-TPL-001, SEC-TPL-002 | block / high; warn / medium | Automatic: templates compiled from variables (SSTI); `template.format(**ctx)` on stored templates |
| Upload storage and SSRF | SEC-UPLOAD-001, SEC-SSRF-001 | review / high | SSRF automatic for Python `requests`; uploads guidance |
| Parameterised queries | SEC-INJ-001 | block / high | Automatic (Python, JS/TS) |
| Security headers | SEC-HEADERS-001 | review / medium | Automatic for disabled helmet protections; otherwise guidance |
| CSRF | SEC-CSRF-001 | review / medium | Automatic: `@csrf_exempt`, `@csrf.exempt`, `WTF_CSRF_ENABLED = False` |
| Clean repository and history | SEC-REPO-001, SEC-REPO-002, SEC-SECRET-001, SEC-SECRET-002 | block / high; warn / medium | Automatic: `repo.sensitive-files`, `gitleaks.secrets`, `gitleaks.history` |
| Network and port isolation | SEC-NET-001 | block / high | Automatic for compose files: `compose.ports` |
| Proxy secret, API docs | SEC-PROXY-002, SEC-CONFIG-002, SEC-PROXY-001 | warn / medium | Automatic: `==` on secrets and signatures, FastAPI without `openapi_url`, unconditional Swagger UI |
| Backup encryption | SEC-BACKUP-001 | review / high | Guidance; dumps committed to the repo are caught by SEC-REPO-001 |

**Built-in repository validators** (no external tool besides git and gitleaks; admins choose options from a fixed
list, never paths or commands):

| Validator | What it does | States |
|---|---|---|
| `repo.sensitive-files` | Every committable file (tracked, or untracked and not ignored) is checked by name and file signature: `.env` files (templates such as `.env.example` are allowed), private keys and key stores, SQLite files and database dumps, spreadsheets. With `gitignore:` set it asks `git check-ignore` whether `.gitignore` covers each pattern; global excludes are ignored. | FAIL with one finding per file or missing pattern; NOT_RUN for the `.gitignore` part outside a git repository |
| `compose.ports` | Parses `docker-compose*.yml` / `compose*.yaml`. Flags database, cache and broker ports (PostgreSQL, MySQL, Redis, MongoDB, RabbitMQ, Kafka, …) published on any interface other than loopback, and, when an nginx/caddy/traefik/haproxy/envoy service exists, other services that publish ports around it. | NO_TARGETS without compose files; CHECK_ERROR for unparsable YAML |
| `gitleaks.history` | `gitleaks git` over the history of all refs (newest `max_commits`) with the default rules. The project's `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow` comments are not used. | Runs only with `harness check --all` (NO_TARGETS otherwise); a shallow CI clone has little history |

**Fixing what they find.** Remove committed sensitive files with `git rm --cached FILE`, add the pattern to
`.gitignore`, and rotate what they exposed. A secret in history stays readable in every clone: rotate it, then
record a governed exception for the old commit (or rewrite history after rotating). A compose finding is fixed
by deleting the `ports:` entry (services still reach each other on the compose network) or binding it to
`127.0.0.1`.
