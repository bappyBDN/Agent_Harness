# 2. Reuse decision matrix

Decisions: **ADOPT** (use as-is), **INTEGRATE** (call or emit its format; no code copied), **ADAPT** (reimplement
an idea in UESH's own code), **IMPORT** (content, with licence obligations), **REFERENCE** (read only), **REJECT**.

| Need | Candidate(s) | Decision | Rationale | Where in UESH |
|---|---|---|---|---|
| Condition / applicability engine | OPA Rego, Ordo, in-house | ADOPT in-house typed AST | Native UNKNOWN, 1:1 with the visual builder, pure Python, no binary | `uesh_core/conditions.py` |
| Release integrity | OPA signed bundles, chock lock | ADAPT | Manifest of SHA-256 per file + Ed25519 signature, trusted keys pinned per project | `uesh_core/release.py`, `signing.py` |
| Lock file | chock `chock.lock`, agentver lockfile | ADAPT | Release key + manifest hash + key fingerprint + git commit + adapter hashes | `uesh_cli/config.py` (`Lock`) |
| Managed instruction blocks | chock markers | ADAPT | Write only between `<!-- uesh:managed:start/end -->`; never clobber user text | `uesh_cli/adapters.py` |
| Agent instruction formats | agents.md, anthropics/skills, awesome-copilot, awesome-cursorrules | INTEGRATE formats | Emit AGENTS.md, CLAUDE.md, SKILL.md, Copilot instructions, Cursor `.mdc` from one release | `uesh_cli/adapters.py` |
| Secrets scanning | Gitleaks 8.30.0 (MIT) | INTEGRATE | Subprocess, `--redact`, checksum-verified binary | `uesh_cli/runners.py` |
| SAST | Semgrep 1.190.0 (LGPL-2.1) | INTEGRATE | Subprocess only (keeps LGPL obligations clean); UESH-authored rules | `uesh_cli/rulesets/` |
| Python patterns | Bandit 1.9.4 (Apache-2.0) | INTEGRATE | Subprocess; test IDs verified against the pinned version (B320 does not exist) | `runners.py` |
| Behavioural evidence | pytest | INTEGRATE | Suite IDs bound by admins; paths owned by the project's `harness.yaml` | `runners.py` |
| Secure coding knowledge | OWASP Cheat Sheets, ASVS 5.0, DevSecOps Guideline | IMPORT (via the import pipeline, with attribution) | CC BY-SA 4.0; ASVS citations as `v5.0.0-x.y.z` | `seed/security/`, import API |
| Policy unit tests / impact diff | Ordo | REFERENCE (deferred) | Per-rule example contexts and pre-publish impact diff: Phase 1b | Roadmap |
| Independent CI verifier | Conftest | INTEGRATE later (optional) | Second verifier in the registry repo; Phase 1 ships the Python verifier | `templates/github-actions/` |
| Runtime tool-call guard | Prempti, Ordo Guard | REFERENCE (deferred) | Requires a daemon or hook binary; not Phase 1 | Roadmap |
| Import hygiene | agentver file policy, awesome-copilot risk survey | ADAPT | Extension allowlist, size, ratio and entry limits, flags for hidden Unicode/HTML/injection text | `services/knowledge.py` |
| Hash-chained audit | chock gate log | ADAPT | `prev_hash`/`entry_hash` chain with a PostgreSQL advisory lock | `uesh_api/audit.py` |
| Agent sync tool | x0c/agentsync | REJECT | Licence excludes Claude; incompatible with Apache-2.0 | none |
| Fleet orchestration | majiayu000/harness | REFERENCE | Scope far beyond Phase 1 | none |

Licence compatibility: UESH is Apache-2.0. Integrated tools run as separate processes and are not redistributed in
the repository; CI downloads pinned releases with checksums. No third-party source code was copied into UESH.
