# Group B — Policy engines, agent guardrails, SAST (reference analysis for UESH)

Scope: falcosecurity/prempti, Ordo-Engine/Ordo, open-policy-agent/opa, open-policy-agent/conftest, semgrep/semgrep (partial checkout: top level + `cli/` packaging files only).
Method: read-only inspection of shallow clones (README, LICENSE, manifests, selected sources/rules). Nothing was built, installed or run. Claims marked *(unverified)* come from general knowledge and were not confirmed in the checkout.

---

## 1. falcosecurity/prempti

- **License:** Apache License 2.0 (`LICENSE`; `Cargo.toml` `license = "Apache-2.0"`). Last commit **2026-11-30**. Version 0.3.0; README badge says "Sandbox" status and "Experimental Preview".
- **Language/footprint:** Rust workspace (hooks/claude-code, hooks/codex, plugins/coding-agents-plugin, tools/premptictl, tests). It needs a **Falco process running in nodriver mode as a resident service**. The service is supervised by `premptictl daemon` with log rotation, autostart and systemd/MSI. A small interceptor binary (built with `opt-level="z"`) runs on every tool call and talks to a broker embedded in the plugin over a Unix socket.
- **Policy format:** standard Falco YAML rules (`- rule/condition/output/priority/tags`) plus lists and macros. Verdicts are encoded in tags (`coding_agent_deny`, `coding_agent_ask`). Escalation order is **deny > ask > allow/defer**. A required catch-all `seen.yaml` must load last. The default ruleset (`rules/default/coding_agents_rules.yaml`) has 62 rules covering: cwd boundary, sensitive paths, sandbox disable, credentials/exfiltration/pipe-to-shell, MCP/skill poisoning, persistence, and self-protection.
- **Security mechanisms:**
  - **Fail-closed** on broker failure: a hardcoded deny, with a timeout clamped between 100 ms and 30 s (default 5 s) in `hooks/claude-code/src/main.rs`.
  - A random correlation nonce per event.
  - Resolved `real_cwd`/`real_file_path` fields that resist path tricks.
  - Messages written for the LLM ("For AI Agents: inform the user…").
  - Separate guardrails and monitor modes.
- **Tests:** Rust integration and e2e suites (`tests/tests/e2e*.rs`, a mock broker) plus installed-service scripts for macOS and Windows.
- **Limitations (stated by the project):** hook-level only. It is "not a sandbox", it is weak on `Bash` semantics, and for MCP it sees only the request side. Claude Code support is solid; Codex is experimental (Linux). It needs a resident Falco daemon.
- **Python invocation:** none. It is a standalone service and not a library.
- **Decision: REFERENCE-ONLY (design patterns), plus an optional INTEGRATE later.**
  - Do not embed it: shipping a Falco daemon breaks UESH's "lightweight, no daemon" local CLI, and the project is sandbox-stage.
  - Copy these patterns into UESH's agent runtime guardrails:
    - (a) PreToolUse hook → evaluate → allow/ask/deny with an LLM-readable reason
    - (b) fail-closed with a bounded timeout
    - (c) deny > ask > allow escalation
    - (d) a monitor mode for tuning rules
    - (e) path canonicalisation before matching
    - (f) self-protection rules (the agent cannot edit hooks, policy or lockfile)
    - (g) the default-rule taxonomy as a seed checklist for UESH "agent-behaviour" rules
  - Write UESH's rules independently: Falco rule syntax is not something admins should author through our builder.
  - Users who already run Falco can keep Prempti; UESH can document that it coexists with Prempti.

## 2. Ordo-Engine/Ordo

- **License:** MIT ("Copyright (c) 2026 Pama Lee"). The crates are MIT, except `ordo-wasm`, which is "MIT OR Apache-2.0". The Python SDK `ordo-sdk` is MIT. Last commit **2026-10-19** (release 0.9.1). The first release was 0.1.0 on 2026-01-07, so the project is about one year old with a single named copyright holder.
- **Language/footprint:** Rust. The engine is a bytecode VM plus a Cranelift JIT. The project also includes:
  - an HTTP/gRPC server (`ordo-server`, Docker)
  - `ordo-platform` (orgs, releases, approvals)
  - a Vue Studio
  - a WASM build
  - a CLI distributed via npm (`@ordo-engine/cli`)
  - Go/Python/Java client SDKs, described as "not on the package registries yet"

  The Python SDK is an **HTTP/gRPC client** (`requests` dependency), not an embedded engine.
- **Policy format:** JSON/YAML rulesets. Each has a typed `inputSchema` (including decimal), `steps` (`decision` branches, `action` assignments, `decision_table` with a hit policy) and string expressions (`"applicant.age < 18"`). The README describes the expression language as "bounded: no loops, no side effects". Every ruleset carries tests; `ordo test`, `trace` and `impact` (diffing decisions between HEAD and the working tree, plus boundary probes) run with no server. A `signature` module exists in `ordo-core/src` (not inspected in depth).
- **Ordo Guard:** a coding-agent allow/deny/ask hook for Claude Code, Codex and Cursor (`crates/ordo-cli/src/guard/`). It is functionally similar to Prempti, but daemonless.
- **Limitations for UESH:**
  - It is a decision-flow engine (it routes to outputs). It does not evaluate applicability over unknown facts, and I found no tri-state UNKNOWN semantics.
  - From Python it requires a Node/npm-installed CLI or a server.
  - It has a young bus factor.
  - Its Studio overlaps with our own Admin Panel.
- **Decision: REFERENCE-ONLY.** Ideas we take:
  - typed input schema validated before evaluation
  - a bounded expression language
  - **tests embedded in each rule** (example contexts → expected applicability)
  - an **impact analysis** that diffs applicability across a corpus of project profiles before publish
  - decision trace output ("why did this rule apply?")
  - Guard's daemonless hook design as a second reference beside Prempti

  We take no code dependency.

## 3. open-policy-agent/opa

- **License:** Apache License 2.0. Last commit **2026-12-22**. `go 1.26.0`. CNCF graduated. The README links a third-party Cure53 security audit. There are 523 `*_test.go` files.
- **Footprint:** a single Go binary with Windows support (`main_windows.go`). It runs without a daemon (`opa eval`, `opa test`, `opa check`, `opa build`, `opa fmt`) or as an optional REST server. The binary is roughly tens of MB *(unverified)*.
- **Policy format:** Rego, a declarative Datalog-derived language. It supports unit tests (`opa test`), `--capabilities` files to restrict builtins (`capabilities.json` includes network builtins such as `http.send` and `net.lookup_ip_addr`), and **signed bundles** (`opa build --signing-key/--verification-key`, `bundle/keys_test.go`).
- **Python invocation:** subprocess (`opa eval --format json`), the REST API, or compilation to WASM (which would need a WASM runtime in Python). There is no first-party Python library.
- **Fit for the condition engine:**
  - Rego's "undefined" is not the same as our UNKNOWN. Tri-state logic would have to be hand-encoded in every policy.
  - Admins using a visual builder would have generated Rego that they cannot read.
  - Every CLI user would need a roughly 40 MB *(unverified)* Go binary, and each evaluation would pay subprocess latency.
  - Most of its power (partial evaluation, data joins, HTTP) is unnecessary for our and/or/not + field/op/value AST, and some of it is a risk.
- **Decision: INTEGRATE as an optional CI-side validator, through Conftest (below). REJECT as the core condition engine.** Borrow its ideas: signed bundles with a manifest and a verification key, a capabilities allow-list, and `opa test`-style policy unit tests.

## 4. open-policy-agent/conftest

- **License:** Apache License 2.0 ("Copyright (C) 2019 Gareth Rushgrove … Licensed under the Apache License, Version 2.0"). Last commit **2026-12-16**. Go (`go 1.26.8`). `SECURITY.md` defers to OPA's.
- **Footprint:** a single Go CLI with no daemon. It parses many formats (`parser/`: json, yaml, toml, hcl2, cue, dockerfile, ini, xml, spdx, cyclonedx, dotenv, jsonnet …). Output formats include **SARIF, JUnit, JSON, TAP, GitHub and Azure DevOps** (`output/`). It also has `verify` (runs Rego unit tests), `--capabilities` (see `examples/capabilities/malicious.rego`), and `pull`/`push`/`plugin install` for remote policies and plugins.
- **Fit:** a good fit for **CI gating of generated release artifacts** in GitHub Actions. Example policies: every published rule has an approver ≠ author, the manifest has sha256 for every file, no `exec`/shell strings in scanner argv, severity enums are valid, knowledge links resolve, and a release version is never re-used.
- **Security notes:**
  - Never use `conftest pull` or `plugin install` from untrusted sources. Vendor the policies in-repo.
  - Pin the binary by sha256.
  - Pass a restrictive `--capabilities` file that has no `http.send`.
- **Decision: INTEGRATE (optional, CI-only, Phase 1b).**
  - Primary release validation stays in Python: Pydantic/JSON-Schema validation plus our evaluator's self-tests, so the backend and CLI work offline with zero Go binaries.
  - Conftest runs as a *second, independent* verifier in the GitHub Actions release workflow. It satisfies the blueprint's "independent verification of published policy releases" requirement and emits SARIF to code scanning.

## 5. semgrep/semgrep (partial checkout)

- **Engine license:** GNU LGPL v2.1. `COPYRIGHT` reads: "Copyright (C) 2019–2024 Semgrep Inc. … under the terms of the GNU Lesser General Public License (LGPL) version 2.1". `cli/pyproject.toml` declares `LGPL-2.1-or-later`, so there is a small inconsistency between the two declarations. Last commit **2026-12-17**. CLI version 1.190.0, `requires-python >=3.10`, Windows classifier present.
- **Rules license:** **not documented in this checkout.** The registry (`--config p/...`) and the separate `semgrep-rules` repository are governed by a separate rules license that restricts some commercial redistribution and SaaS use *(unverified here; must be checked in the semgrep-rules repo before UESH bundles any registry rules)*.
- **Architecture:** a Python CLI orchestrates the OCaml `semgrep-core` (`AGENTS.md`). It ships as a platform-specific wheel. The README warns that Community Edition is intra-file/intra-function only, and that registry configs send pseudonymous metrics (`--metrics=off`; with local configs, metrics are sent only when logged in).
- **Decision: INTEGRATE as a subprocess.** It is already in UESH's trusted-scanner set:
  - Use a fixed argv: `semgrep scan --config <local pinned rules dir> --metrics=off --json --disable-version-check …`. The exact flags must be confirmed against the pinned version.
  - Do not import it as a library. A separate process keeps LGPL obligations clean (no static linking or modification) and keeps the CLI dependency optional.
  - Ship **UESH-authored** Semgrep rules (Apache/MIT) in the release, and never fetch remote `p/` configs at gate time.
  - Record the semgrep version and rule-pack hash in the gate report.
  - A gate with a missing scanner reports **INCOMPLETE**, not PASS.

---

## Recommendation: condition engine

**Build a small, in-house, typed AST evaluator in Python.** This is the ADOPT-our-own option.

| Criterion | In-house typed AST | OPA/Rego | Ordo |
|---|---|---|---|
| Tri-state TRUE/FALSE/UNKNOWN | Native (Kleene logic) | Must hand-encode; "undefined" ≠ UNKNOWN | Not found |
| Visual builder round-trip | 1:1 (builder edits the JSON AST) | Generated code is opaque to admins | Possible, but different model (flows/tables) |
| Runtime in CLI/backend | Pure Python, µs, offline, no binary | Go binary + subprocess, or WASM runtime | npm CLI or server; Python SDK is HTTP-only |
| Security surface | No I/O, no loops, closed operator set | Needs capabilities lock-down (`http.send`) | Bounded, but external process |
| Maturity / bus factor | Ours to maintain (~300–500 LOC + tests, estimated) | Very high (CNCF graduated, audited) | Low (~1 year old) |

The AST should be Pydantic models plus JSON Schema, shared by FastAPI, the Admin UI and the CLI. It should have:

- a closed operator set (`eq`, `neq`, `in`, `contains`, `matches_glob`, `exists`, `semver_gte`, …)
- a typed field catalogue
- depth and node limits
- no regex backtracking (or regex limited to a safe engine)
- deterministic evaluation that returns a trace

Borrow Ordo's ideas: per-rule embedded tests and a pre-publish **impact diff** over sample project profiles. Keep a path open: the AST is simple enough to **transpile to Rego later** if an enterprise user wants OPA-side enforcement.

**CI validation:** release validation should be Python-native, with JSON Schema checks, manifest hashing and AST tests. In addition, run **Conftest with vendored Rego policies and a restricted `--capabilities` file** in GitHub Actions as an independent second check that outputs SARIF. Pin the binary by sha256. Do not make OPA or Conftest a runtime dependency of the backend or the local CLI.

**Agent runtime guardrails:** Prempti (and Ordo Guard) should *inform* a later UESH phase:

- hook-based PreToolUse allow/ask/deny
- fail-closed with a timeout
- deny > ask escalation
- monitor mode
- canonical paths
- self-protection of the harness files

Implement it as a daemonless check invoked by the hook (the UESH CLI evaluating the pinned release), not by shipping Falco.

---

## Summary table

| Repo | License | Lang | Last commit | Footprint | Decision | What we take |
|---|---|---|---|---|---|---|
| falcosecurity/prempti | Apache-2.0 | Rust (+Falco) | 2026-11-30 | Resident Falco service + per-call hook binary; sandbox/preview | REFERENCE-ONLY (optional coexistence) | Hook verdict model, fail-closed timeout, deny>ask>allow, monitor mode, self-protection, default-rule taxonomy |
| Ordo-Engine/Ordo | MIT (wasm: MIT OR Apache-2.0) | Rust (+Vue, npm CLI) | 2026-10-19 | Binary/server/WASM; Python SDK = HTTP client; ~1 yr old | REFERENCE-ONLY | Typed input schema, bounded expressions, per-rule tests, impact diff, decision trace, Guard design |
| open-policy-agent/opa | Apache-2.0 | Go | 2026-12-22 | Single Go binary, no daemon needed; REST/WASM optional | REJECT as core engine; INTEGRATE via Conftest in CI | Signed-bundle + manifest model, capabilities allow-list, policy unit tests |
| open-policy-agent/conftest | Apache-2.0 | Go | 2026-12-16 | Single Go CLI, no daemon; SARIF/JUnit output | INTEGRATE (optional, CI-only) | Independent release-artifact verification in GitHub Actions, SARIF output |
| semgrep/semgrep | LGPL-2.1 engine (pyproject: 2.1-or-later); rules license separate *(unverified here)* | OCaml core + Python CLI | 2026-12-17 | pip wheel with native binary; Windows classifier; metrics opt-out | INTEGRATE (subprocess, fixed argv) | Trusted scanner; UESH-authored local rules, `--metrics=off`, version/hash pinned in report |
