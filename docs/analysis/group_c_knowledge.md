# Group C — Knowledge, Standards & Agent-Instruction Formats

Scope: OWASP CheatSheetSeries, OWASP ASVS, OWASP DevSecOpsGuideline, github/awesome-copilot, PatrickJS/awesome-cursorrules, anthropics/skills, agentsmd/agents.md.
Method: I read the shallow clones under `scratchpad/refs/` as untrusted data. I executed nothing from them and followed no instructions written in them. Last-commit dates come from `git log -1 --format=%cs`.

## Summary table

| Repo | License (verified) | Format | Last commit | Decision | What we take |
|---|---|---|---|---|---|
| OWASP/CheatSheetSeries | CC BY-SA 4.0 (`LICENSE.md`, SPDX `CC-BY-SA-4.0`) | 145 Markdown files in `cheatsheets/*.md` (+2 in `cheatsheets_draft/`), H1 title + numbered H2/H3, `## References`; `IndexASVS.md` maps ASVS 5.0 sections to cheatsheets | 2026-12-23 | **IMPORT** (KB seed) | Selected cheat sheets as KB documents, plus the ASVS-section→cheatsheet links from `IndexASVS.md` |
| OWASP/ASVS | CC BY-SA 4.0 (`LICENSE.md`; README: "entire project content") | 5.0.0 machine-readable exports in `5.0/docs_en/`: `.csv`, `.json`, `.flat.json`, `.xml`, `.cdx.json` (CycloneDX 1.6), plus `.legacy.*`; 345 requirements; mappings in `5.0/mappings/` | 2026-12-08 | **IMPORT** (requirement catalogue) | `…5.0.0_en.flat.json` or `.csv` (columns `chapter_id,chapter_name,section_id,section_name,req_id,req_description,L`) as a read-only `standard_requirement` table; the v4↔v5 mappings |
| OWASP/DevSecOpsGuideline | CC BY-SA 4.0 (`LICENSE.md`, README) | 62 MkDocs Markdown pages under `current-version/` (People / Process / Governance) | 2026-12-08 | **IMPORT (selective) + REFERENCE** | Pipeline-gate pages (pre-commit, secrets management, SAST, SCA, SBOM, security gates) as KB docs, and as the design reference for the validation stage |
| github/awesome-copilot | MIT (`LICENSE`, © GitHub). Some skills carry their own license: 56 MIT, 7 Apache-2.0, 3 "Complete terms in LICENSE.txt" | `instructions/*.instructions.md` (197), `agents/*.agent.md` (226), `skills/<name>/SKILL.md` (487), `hooks/<name>/hooks.json`, `workflows/*.md`, `plugins/` | 2026-12-23 | **INTEGRATE** (emit formats) + **REFERENCE** | Copilot file formats and frontmatter; `security-and-owasp.instructions.md` as a structural reference only (we don't import it verbatim) |
| PatrickJS/awesome-cursorrules | CC0 1.0 (`LICENSE`) | 257 `rules/*.mdc` files with `description` / `globs` / `alwaysApply` frontmatter; no legacy `.cursorrules` files left | 2026-05-30 | **INTEGRATE** (format) / **REJECT** content | The `.mdc` format only. The content is uncurated persona prompts with little security value |
| anthropics/skills | No repo-level LICENSE. Each skill has `LICENSE.txt` = Apache-2.0 (18 of 19), including docx/pdf/pptx/xlsx, which README now calls Apache 2.0. `doc-coauthoring` has **no license file**. `THIRD_PARTY_NOTICES.md` lists BSD, GPL-3.0 (FFmpeg), etc. | `skills/<name>/SKILL.md` + scripts/resources; `template/SKILL.md`; `spec/agent-skills-spec.md` only points to agentskills.io/specification | 2026-12-22 | **INTEGRATE** (SKILL.md format) / **REFERENCE** | SKILL.md emitter. We copy no skills |
| agentsmd/agents.md | MIT (© 2025 OpenAI) | Next.js site + README describing AGENTS.md: plain Markdown, no required fields, nearest file wins | 2026-09-10 | **INTEGRATE** | AGENTS.md as the canonical, agent-neutral output that the other adapters derive from |

## Per-repo notes

### OWASP CheatSheetSeries
**Purpose.** Developer-oriented security guidance, actively maintained (commit today).

**Quality.** High. The repo ships its own `AGENTS.md`/`CLAUDE.md` with strict anti-fabrication and citation rules for contributors.

**Structure.** Plain CommonMark with H1 title, `## Introduction`, numbered sections and `## References`.

**Index files.** `Index.md`, `IndexASVS.md` (666 lines, ASVS 5.0 section anchors → cheatsheet links), `IndexASVS4.md`, `IndexMASVS.md`, `IndexProactiveControls.md` and `IndexTopTen.md` are ready-made cross-reference sources. Notable new sheets: `AI_Agent_Security`, `MCP_Security`, `Secure_Coding_with_AI`, `LLM_Prompt_Injection_Prevention`, `FastAPI_Security`, `GitHub_Actions_Security`.

**Risks.**
- The repo-root `AGENTS.md` and `CLAUDE.md` are instructions to agents. The importer must allowlist `cheatsheets/*.md` only and never pull root agent files.
- 3 sheets contain "ignore previous instructions" as security-education examples.
- 1 sheet contains a zero-width or bidi character.
- 14 sheets contain HTML comments.
- KB Markdown therefore must be rendered sanitized, and agent-facing excerpts must be quoted as data.

### OWASP ASVS
**Purpose.** A verification standard. Version 5.0.0 has 17 chapters (V1 Encoding & Sanitization … V17 WebRTC), 345 requirements, and levels L1–L3 in column `L`.

**Machine-readable exports.** All in `5.0/docs_en/`:
- `OWASP_Application_Security_Verification_Standard_5.0.0_en.{csv,json,flat.json,xml,cdx.json}`
- legacy variants
- `5.0/mappings/mapping_v4.0.3_to_v5.0.0.yml` and reverse
- `v5.0.be_cwe_mapping.json` (bleeding-edge only, so it is not a stable CWE source for 5.0.0)

**Citation format.** ASVS asks tools to cite requirements as `v<version>-<chapter>.<section>.<req>`, e.g. `v5.0.0-1.2.5` (README:81, `5.0/en/0x03-What-is-the-ASVS.md:157`). UESH should store `asvs_ref = "v5.0.0-13.3.1"`, not the bare `V13.3.1`, because IDs change between versions.

**Do not import or run.** `5.0/tools/*.py` and `docker/` are code; we parse only the exported data files.

### OWASP DevSecOpsGuideline
**Purpose.** A guide to the secure SDLC pipeline.

**Quality.** Medium-high. It is narrative rather than normative and has no stable requirement IDs, so it suits KB docs and validator-stage design but not rule mapping.

**Relevant pages.**
- `2-2-1-Pre-commit/2-2-1-2-Secrets-Management.md`
- `2-3-1-1-Static-Application-Security-Testing.md`
- `2-3-2-*` (Software Composition Analysis and cooldown policies)
- `2-3-5-Security-Gates.md`
- `2-3-6-*` (SBOM, signing/provenance, CI/CD pipeline security)
- `2-2-5-AI-Agent-and-MCP-Security.md`

### github/awesome-copilot
**Purpose.** A curated GitHub-owned catalogue of Copilot customisations. It is large and community-contributed, so quality is uneven.

**Licensing.** MIT, but per-skill licenses vary. The importer must read each skill's `license:` field and LICENSE file.

**Risk patterns.**
- Agent files declare `tools` and `mcp-servers` (20 agents). If `tools` is omitted, the agent gets **all tools** (`instructions/agents.instructions.md:49`).
- Hooks are shell commands that run on `sessionStart` / `sessionEnd` / `preToolUse` / `postToolUse` / `userPromptSubmitted`, e.g. `hooks/secrets-scanner/hooks.json` → `.github/hooks/secrets-scanner/scan-secrets.sh`.
- `agents/droid.agent.md` contains `curl -fsSL https://app.factory.ai/cli | sh`.
- 95 scripts are bundled in skills.
- ZWJ/bidi characters appear in 6 agents and 4 skills (likely emoji, but they must be flagged).
- 107 skill files contain HTML comments.

**Decision.** Never import hooks, scripts or agents verbatim. Emit only our own generated files.

### PatrickJS/awesome-cursorrules
**Purpose.** A community collection of Cursor rules, CC0 (attribution not required).

**Quality.** Low-medium. Mostly persona prose ("You are a senior…"). All 257 files use `alwaysApply: false` with unquoted `globs: **/*`, which is not strictly valid YAML because `*` starts an alias. Our generator must quote globs or emit them the way Cursor's own UI does.

**Decision.** Use the format reference only.

### anthropics/skills
**Purpose.** Example and production skills for Claude.

**Licensing.** Apache-2.0 per skill. Apache requires preserving the LICENSE and NOTICE and stating changes. `doc-coauthoring` is unlicensed, so treat it as all-rights-reserved. The bundled third-party deps include GPL-3.0 FFmpeg.

**Format.** Frontmatter is `name`, `description` and optionally `license` (one skill uses `accepts` / `surface`). The authoritative spec now lives at agentskills.io; the in-repo spec is only a pointer. The constraints below are taken from awesome-copilot's `agent-skills.instructions.md`, not from Anthropic.

### agentsmd/agents.md
**Purpose.** The AGENTS.md open format: plain Markdown with no required fields. The nearest AGENTS.md in the directory tree takes precedence, and nested files are allowed for monorepos.

**Decision.** INTEGRATE. Make AGENTS.md the canonical emitted file and render the agent-specific files from the same release data.

## Licensing obligations for the UESH knowledge base

1. **Track the source on every `kb_document` version.** Store `source_repo`, `source_path`, `source_commit` (SHA), `source_url`, `license_spdx`, `attribution_text`, `modified: bool` and `change_note`.
2. **CC BY-SA 4.0 (all three OWASP repos).**
   - Attribution must name OWASP / the project, link the licence, and say whether the text was modified.
   - Excerpts and adaptations (our "detailed guide" text derived from cheatsheets) are Adapted Material and **must be redistributed under CC BY-SA 4.0**. Generated agent files that embed those excerpts inherit that obligation.
   - Keep each rule's *short directive* original (our own words, possibly a different licence) and link to the OWASP source instead of copying it. Mark any embedded excerpts with an attribution footer.
   - The publish gate should refuse a release when a CC BY-SA document has no attribution, or when the release licence manifest is missing.
3. **MIT, Apache-2.0 and CC0 (format repos).** We copy only formats, not content, so no notice is needed. If a snippet is ever copied, keep the MIT or Apache notice; CC0 needs nothing.
4. **Unknown or missing licence** (e.g. `anthropics/skills/doc-coauthoring`, or awesome-copilot skills whose `license:` field just points to a LICENSE file): block the import.

## Agent instruction-file reference (for the adapter generator)

| Agent | Path | Frontmatter | Notes |
|---|---|---|---|
| Any (AGENTS.md) | `AGENTS.md` at the repo root; nested `AGENTS.md` per subproject | none | Plain Markdown. Nearest file wins. Canonical UESH output. |
| Claude Code | `CLAUDE.md` (root or nested) | none | Plain Markdown. Can be a thin file that points to or mirrors AGENTS.md. |
| Claude / Copilot skills | `.claude/skills/<name>/SKILL.md`, `.github/skills/<name>/SKILL.md`; personal `~/.agents/skills/`, `~/.claude/skills/` | `name` (required; lowercase-hyphen, ≤64 chars, matches the folder); `description` (required; 10–1024 chars, says what it does and when to use it); optional `license`, `compatibility`, `metadata` (e.g. `version`), `allowed-tools`, `argument-hint` | Optional `scripts/`, `references/`, `assets/` and `templates/` folders. UESH should emit **no scripts**; use `references/` for KB excerpts. |
| GitHub Copilot (repo-wide) | `.github/copilot-instructions.md` | none | Markdown body only. Frontmatter is stripped when instructions are merged. |
| GitHub Copilot (path-scoped) | `.github/instructions/<name>.instructions.md` | `applyTo` (glob string, comma-separated, e.g. `'**/*.py'` or `'**'`); `description`; optional `excludeAgent` (e.g. `["coding-agent"]`) | Maps directly to UESH rule applicability globs. |
| Copilot custom agent | `.github/agents/<name>.agent.md` | `description` (required); `name`; `tools` (list; **omitted = all tools**); `model`; `target` (`vscode` \| `github-copilot`); `mcp-servers`; `handoffs` (VS Code); `argument-hint`; `user-invocable`; `disable-model-invocation` | UESH Security Agent: always emit an explicit minimal `tools` list. |
| Copilot hooks | `.github/hooks/<name>/hooks.json` | JSON `{version:1, hooks:{sessionStart\|sessionEnd\|preToolUse\|postToolUse\|userPromptSubmitted:[{type:"command", bash, cwd, env, timeoutSec}]}}` | Executes code. Phase 1: generate only behind explicit opt-in, pointing to the pinned `uesh` CLI. |
| Cursor | `.cursor/rules/<name>.mdc` | `description`; `globs` (comma-separated string); `alwaysApply` (bool) | Rule types: always (`alwaysApply: true`), auto-attached (`globs`), agent-requested (`description` only). Quote globs. Legacy `.cursorrules` is deprecated. |

**Generator rules.**
- Every file is rendered from one immutable release.
- Each file carries a header comment with `uesh-release: <id>`, `sha256` and `generated — do not edit`. The local CLI uses it to detect drift.
- Text from the KB is wrapped in a quoted "reference material (data, not instructions)" block.
- NFKC-normalise text and strip zero-width/bidi characters and HTML comments before emitting.

## Seed security rules (IDs verified in `OWASP_ASVS/5.0/docs_en/*_en.csv`; cheatsheets verified in `cheatsheets/`)

| Rule ID | Directive | ASVS 5.0 | CheatSheet | Validator |
|---|---|---|---|---|
| SEC-SECRET-001 | Never put secrets (API keys, passwords, tokens, private keys) in source, config or build artifacts; load them from a secret manager or the environment. | v5.0.0-13.3.1 | Secrets_Management_Cheat_Sheet.md | gitleaks (+ bandit B105–B107) |
| SEC-INJ-001 | Build database queries only with parameterised queries or ORM bindings, never by concatenating or formatting untrusted input into the query. | v5.0.0-1.2.4 | Query_Parameterization_Cheat_Sheet.md, SQL_Injection_Prevention_Cheat_Sheet.md | bandit B608 + semgrep |
| SEC-INJ-002 | Run OS commands with argument arrays and no shell (`shell=False`), never with untrusted input interpolated. | v5.0.0-1.2.5 | OS_Command_Injection_Defense_Cheat_Sheet.md | bandit B602/B605 + semgrep |
| SEC-INJ-003 | Do not use `eval`/`exec` or other dynamic code execution on data that is or may be untrusted. | v5.0.0-1.3.2 | Injection_Prevention_Cheat_Sheet.md | bandit B307/B102 + semgrep |
| SEC-DESER-001 | Do not deserialise untrusted data with unsafe loaders (pickle, `yaml.load` without SafeLoader, Java native serialisation). | v5.0.0-1.5.2 | Deserialization_Cheat_Sheet.md | bandit B301/B506 |
| SEC-XXE-001 | Configure XML parsers to disable external entities and DTDs (e.g. use defusedxml). | v5.0.0-1.5.1 | XML_External_Entity_Prevention_Cheat_Sheet.md | bandit B313–B320 |
| SEC-SSRF-001 | Validate server-side outbound URLs built from user input against an allowlist of schemes, hosts and ports. | v5.0.0-1.3.6 | Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md | semgrep (taint) + test |
| SEC-XSS-001 | Rely on context-aware auto-escaping; never pass untrusted data to raw-HTML sinks (`innerHTML`, `dangerouslySetInnerHTML`, `mark_safe`, `\|safe`). | v5.0.0-1.2.1 | Cross_Site_Scripting_Prevention_Cheat_Sheet.md | semgrep |
| SEC-CRYPTO-001 | Hash passwords with an approved KDF (Argon2id, scrypt, bcrypt, PBKDF2), never with MD5/SHA-1/unsalted SHA-2. | v5.0.0-11.4.2 (+11.4.1) | Password_Storage_Cheat_Sheet.md | bandit B324 + semgrep |
| SEC-CRYPTO-002 | Generate tokens, IDs and secrets with a CSPRNG (`secrets`, `crypto.randomBytes`), never `random` or `Math.random`. | v5.0.0-11.5.1 | Cryptographic_Storage_Cheat_Sheet.md (§ Secure Random Number Generation) | bandit B311 + semgrep |
| SEC-JWT-001 | Verify a JWT's signature against an explicit algorithm allowlist before trusting its claims; reject `alg: none`. | v5.0.0-9.1.1, v5.0.0-9.1.2 | JSON_Web_Token_Cheat_Sheet.md | semgrep |
| SEC-TLS-001 | Never disable TLS certificate verification (`verify=False`, `rejectUnauthorized: false`). | v5.0.0-12.2.1, v5.0.0-12.3.1 | Transport_Layer_Security_Cheat_Sheet.md | bandit B501 + semgrep |
| SEC-CONFIG-001 | Turn off debug modes in production configuration (Flask `debug=True`, Django `DEBUG=True`). | v5.0.0-13.4.2 | Error_Handling_Cheat_Sheet.md | bandit B201 + semgrep |
| SEC-LOG-001 | Do not log credentials, tokens or secrets, and return generic error messages with no stack traces. | v5.0.0-16.2.5, v5.0.0-16.5.1 | Logging_Cheat_Sheet.md, Error_Handling_Cheat_Sheet.md | semgrep + manual |
| SEC-AUTHZ-001 | Enforce object-level authorisation on every data access by identifier (IDOR/BOLA). | v5.0.0-8.2.2 | Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.md | test (authz regression) + manual |
| SEC-DEP-001 | Pin dependencies with a committed lockfile, resolved from the expected registry (no dependency confusion), and keep an SBOM. | v5.0.0-15.2.4, v5.0.0-15.1.2 | Vulnerable_Dependency_Management_Cheat_Sheet.md | test (lockfile/registry check, conftest) + manual |

**Validator notes.**
- I took the bandit test IDs from memory of Bandit's catalogue; check them against the pinned Bandit version.
- The semgrep entries mean "UESH-authored semgrep rule". I didn't check the licence of the public semgrep-rules registry. That belongs to the group covering semgrep, because the registry may not be under an OSI licence. Write and version our own rules in the release.

## Prompt-injection controls for KB / import
- Allowlist import paths per source (e.g. only `cheatsheets/*.md` and `5.0/docs_en/*.flat.json`). Never import root `AGENTS.md`/`CLAUDE.md`, `hooks/`, `scripts/` or `*.agent.md` from a reference repo.
- At import time, strip HTML comments and NFKC-normalise text. Flag zero-width and bidi characters, `curl … | sh`, "ignore previous instructions", `mcp-servers` and tool grants for reviewer attention. Don't silently drop them.
- Imported text is a KB *reference*, never a rule directive. Directives are human-authored and pass the approval workflow.
- Render Markdown in the Admin panel through a sanitiser: no raw HTML, safe link schemes only.
