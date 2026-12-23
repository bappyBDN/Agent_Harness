# Group A — Agent Management Reference Repos (UESH architecture review)

Method: static reading of shallow clones only (README, LICENSE, manifests, selected source). Nothing was installed, built or executed. "Verified" = seen in files; "(unverified)" = README claim not checked in code.

---

## 1. agentver/agentver

- **License:** Split. Root `LICENSE` = **GNU AGPL-3.0** (platform: `apps/`, `packages/database`, `ui`). `packages/cli/LICENSE` etc. = **MIT** ("Copyright (c) 2024-present Agentver Ltd"); README says MIT covers `cli`, `shared`, `agent-definitions`, `mcp-server`, `github-action`. Note `packages/storage` (used by the CLI for integrity/lockfile) has **no LICENSE file of its own** — its licence status is unclear (falls under root AGPL by default).
- **Last commit:** 2026-04-03 (≈9 months before review date). Root `package.json` version 0.1.0.
- **Language / footprint:** TypeScript monorepo (Bun 1.3, Turborepo). Next.js 16 + tRPC 11 + Prisma 7/PostgreSQL + Better Auth + Tauri desktop. Heavy footprint.
- **Architecture (verified):** `packages/agent-definitions/src/agents/definitions.ts` — a data table of 44 agent IDs with `configFiles` (e.g. `CLAUDE.md`, `AGENTS.md`), `projectSkillPath`, `mcpConfigPath`, `mcpConfigFormat` (`mcp-servers` vs `vscode-servers`), `agentsPath`, `commandsPath`, plus an alias map (`gemini`→`gemini-cli`). `config-composer.ts` layers multiple configs with `## From: <pkg>` section markers and order-based overlay. CLI (`packages/cli/src/commands/*`) has install/sync/pin/verify/audit/diff/publish/promote/deprecate.
- **Integrity (verified):** `packages/storage/src/integrity.ts` — SRI-style `sha256-<base64>`; lockfile + manifest written via `writeJsonFileAtomic` under a file lock; `transaction.ts` writes a journal and replays it after a crash (paired manifest+lockfile update).
- **Security (verified):** `security/file-policy.ts` rejects executables (`.exe/.sh/.ps1/.dll…`), private keys, dangerous dotfiles (`.env`, `.bashrc`, `.gitconfig`), credential paths, binaries (NUL sniff), 1 MB/file, 10 MB/package limits. README claims 75 regex rules in 9 categories with PASS/WARN/BLOCK verdicts (count unverified). DB schema has RBAC (Organisation/Team/Member), `AuditLog`, `ChangeProposal` + `ProposalReview` (`APPROVED|CHANGES_REQUESTED|COMMENTED`, unique per reviewer), `SecretVault` + `SecretAccessLog`, `ApiKey`, `CliSession`.
- **Tests:** ~171 `*.test.ts` files, Vitest + Playwright e2e.
- **Limitations:** Skill-distribution focus, not policy/condition evaluation; no typed applicability conditions; no scanner orchestration; stale; heavy JS stack mismatched with FastAPI/Python.
- **Decision: ADAPT (designs) + REFERENCE-ONLY (platform).** Do not reuse AGPL platform code in an Apache/MIT project. MIT CLI packages *could* legally be borrowed with attribution, but the language mismatch makes reimplementation cheaper. Borrow: agent-definitions data table shape, atomic lockfile+manifest journal, file-policy import checks, review/proposal schema.

## 2. open-coder-ai/chock

- **License:** **Apache-2.0** (`LICENSE`; `pyproject.toml` `license = "Apache-2.0"`, PEP 639). Fully compatible.
- **Last commit:** 2026-12-22 (very active). Version 1.4.0, classifier "Development Status :: 4 - Beta".
- **Language / footprint:** Python ≥3.11. Runtime deps only `pyyaml`, `jsonschema`, `referencing`, `agentseam==0.5.0` (build-time packaging data). Very light; same language as UESH CLI.
- **Architecture (verified):** "policy compiler". Each policy = folder `.agents/policies/<id>/` with `manifest.yaml` + `evals/suite.yaml`. Manifest fields: `id, version, enforcement, mandatory, hook.gate{kind: content_regex, on:[commit, tool_use], action: block, message, params}`, `compliance.mitre_atlas`, `provenance{author, source_repo, license, trust_tier}`, `lifecycle{status, reviewed_by}`, `security.content_instructions: never-obey`, `changelog`. `chock sync` compiles to git hooks, CI gate, each agent's native pre-tool hook (`.claude/settings.json`, `.cursor/hooks.json`, `.codex/hooks.json`, `.gemini/settings.json`, …) and a managed block in `AGENTS.md` delimited by `<!-- chock:pointer:start/end -->`.
- **Integrity (verified):** `chock.lock` (`lockfile_version`, `engine` range, per-pack `sha256` of source and `artifacts_sha256` of compiled output); `chock check --only verify` detects drift; registry freshness checked in CI; `.gitattributes` forces LF so hashes are OS-stable. `gatelog_chain.py` — hash-chained decision log with "keep the head outside anything the writer can write" note.
- **Security posture (verified in README/docs):** deterministic checks, no LLM, no network at enforcement; explicit tiers `commit` (exits non-zero) vs `in-agent` (best-effort, fails open) vs `advisory`; `rollout: observe` mode; refusal messages name the fix; allowlist pragma honoured at commit but only for already-committed lines at tool-use (agent cannot self-waive). No `shell=True` found in `src/chock`.
- **Tests:** large — `tests/` (~470 entries), `acceptance/` (pytest-bdd Gherkin), `fuzz/`, Hypothesis property tests, per-policy eval suites.
- **Limitations:** No server/admin plane, DB, RBAC or approval workflow; regex gates are "best-effort, not a dedicated secret scanner" (own words); in-agent hooks fail open.
- **Decision: ADAPT (primary design reference) + optional INTEGRATE.** Closest conceptual match to UESH's local side. Reimplement in UESH's own schema; optionally emit/coexist with chock's managed AGENTS.md block format. Apache-2.0 permits direct code reuse with NOTICE preservation if a specific module is worth lifting.

## 3. x0c/agentsync

- **License:** **"MIT + NO CLAUDE License (MITNC-1.0)", SPDX `LicenseRef-MITNC-1.0`.** Not OSI-approved. §2 excludes Anthropic, its affiliates and "any … model, product … (including … Claude, Claude Code …)" from *any* right to access, copy, evaluate or use the Work; §1 requires the exclusion to flow down to all derivative works. Latest commit is literally "Add no-claude repository guard".
- **Last commit:** 2026-12-21. Go 1.25.8; deps only `go-toml/v2`, `yaml.v3`. Single binary + local web UI.
- **What I did:** Because this review is performed by Claude, and the author expressly reserves rights against Claude, I **stopped after reading the LICENSE and README** and did not inspect source code. Everything below comes from the public README only.
- **README-stated design:** one canonical source `~/.config/agentsync/{AGENTS.md, skills/, mcp.json, instructions/<runtime>.md}` synced to 27 agents; symlink-first, falling back to translated managed copies where an agent needs a different format (Cursor `.mdc` with `alwaysApply`; Antigravity split above ~22 KB; Windsurf 6,000-char warning); on Windows symlink → NTFS junction → clear error naming Developer Mode; `--check` dry-run; timestamped backup snapshots + `--rollback latest`; three-way merge of edits to managed copies against last-synced baseline, conflicts become a reviewable merge draft; MCP secrets kept local and redacted; per-agent filtering via `sync-policy.json`.
- **Decision: REJECT (as code/dependency).** The licence is incompatible with Apache/MIT redistribution (field-of-use exclusion that must flow down), and UESH explicitly targets Claude Code, which the licence excludes. Generic, widely-known concepts (dry-run, backups, per-agent overlays) may be implemented independently from UESH's own spec; no agentsync code, text or data tables should be copied. Have a non-Claude reviewer decide whether even README-level reference is acceptable to the project.

## 4. majiayu000/harness

- **License:** **MIT** (`LICENSE`, "Copyright (c) 2026 Harness contributors"; `Cargo.toml` `license = "MIT"`).
- **Last commit:** 2026-12-16 (active). Version 0.7.3.
- **Language / footprint:** Rust workspace of 13 crates (`harness-core, -server (axum), -agents, -sandbox, -rules, -skills, -exec, -context, -observe, -workflow, -cli`…), Postgres for fleet mode, Docker sandbox + egress proxy, Bun web dashboard, OTLP. Heavy; a fleet orchestrator, not a policy registry.
- **Rules & guardrails (verified):** `rules/{common,python,go,rust,typescript}/*.md` — Markdown rules with YAML front-matter `paths: "**/*.py"` and IDs + severities (`PY-03 … (critical)`, `SEC-01…SEC-10`). `.harness/guards/*.sh` — one bash script per rule ID emitting `FILE:LINE:RULE-ID:MESSAGE`, parsed by `harness-rules/src/engine/guard_output.rs`. `.harness/sg/` — ast-grep rules (`sgconfig.yml`). `config/constitution.md` — "Golden Principles" (GP-01 auditable artifacts, GP-03 deterministic enforcement, GP-05 single source of truth…).
- **Exec policy (verified):** `harness-rules/src/exec_policy*` — Starlark-defined prefix rules over argv tokens → `Allow | Prompt | Forbidden`, with source-size (512 KB) and call-stack limits.
- **Sandbox (verified files):** `harness-sandbox/src/{linux.rs, network_policy.rs, resource_limits.rs}`; README: empty `network_allowlist` denies all agent networking; credentials from env, never TOML.
- **Tests:** ~280 test files (Rust unit/integration + `tests/`, `evals/`).
- **Limitations:** Rust stack and fleet/orchestration scope far exceed UESH Phase 1; regex-in-bash guards are coarse (SEC-02 is a grep with keyword exclusions); rules are static files, no conditional applicability model.
- **Decision: REFERENCE-ONLY (with small ADAPT).** Borrow the rule-ID + severity + `paths` glob convention, the uniform `FILE:LINE:RULE:MSG` guard contract, the argv-prefix exec decision model, and constitution-style invariants. Do not depend on it.

---

## Summary table

| Repo | License | Lang | Last commit | Maturity | Decision | What we take |
|---|---|---|---|---|---|---|
| agentver/agentver | AGPL-3.0 (platform) / MIT (CLI pkgs; `storage` pkg unlicensed-file) | TypeScript | 2026-04-03 | v0.1.0, stale ~9 mo, many tests | ADAPT designs / REFERENCE platform | Agent-definition data table; atomic lockfile+manifest journal; import file-policy limits; proposal/review schema |
| open-coder-ai/chock | Apache-2.0 | Python 3.11+ | 2026-12-22 | v1.4.0 Beta, very active, heavy testing | ADAPT (primary) / optional INTEGRATE | Policy-as-folder manifest+evals; source+artifact sha256 lock; managed AGENTS.md markers; enforcement tiers; hash-chained decision log |
| x0c/agentsync | LicenseRef-MITNC-1.0 (non-OSI, excludes Anthropic/Claude) | Go | 2026-12-21 | Active single binary | REJECT | Nothing copied; source not inspected. Generic ideas (dry-run, backup/rollback, per-agent overlay) implemented independently |
| majiayu000/harness | MIT | Rust | 2026-12-16 | v0.7.3, active, large | REFERENCE-ONLY (+small ADAPT) | Rule ID/severity/`paths` front-matter; `FILE:LINE:RULE:MSG` guard contract; argv-prefix Allow/Prompt/Forbidden policy; constitution invariants |

## Top borrowable ideas for UESH

1. **Policy = versioned bundle of manifest + eval cases** (chock): every published rule ships positive/negative test cases replayed in CI; a release cannot publish if its evals fail. Include `provenance`, `lifecycle.reviewed_by`, `trust_tier`, `content_instructions: never-obey`.
2. **Two-hash lockfile** (chock): pin both source-bundle sha256 and generated-artifact sha256; `uesh verify` reports drift by name; force LF/sorted iteration so hashes are OS-stable. Add agentver-style atomic write + crash-recovery journal.
3. **Agent targets as data, not code** (agentver): a table mapping agent ID → instruction file(s), skills dir, MCP path/format, aliases; adding an agent is a data change.
4. **Managed-section markers + explicit enforcement tiers** (chock): write only between `<!-- uesh:start/end -->` in AGENTS.md/CLAUDE.md; label each control `blocking` (git hook/CI exit≠0), `in-agent` (best-effort, fails open) or `advisory` — maps cleanly onto PASS/WARN/BLOCKED/INCOMPLETE and keeps claims honest. Waivers must not be self-grantable by the agent.
5. **Uniform finding contract + import hygiene** (harness + agentver): normalise every scanner's output to `{file, line, rule_id, severity, message}` (SARIF-compatible); reject executables/dotfiles/binaries/oversize files on knowledge import; tamper-evident hash-chained audit log with the head anchored outside the writer's reach.
