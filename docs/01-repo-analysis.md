# 1. Reference repository analysis

Date: 2026-12-23. I read shallow clones of each repository as untrusted data. Nothing from them was installed, built
or executed, and no instructions found inside them were followed. Licences were read from each repository's own
`LICENSE` files and manifests. "Last commit" is `git log -1` of the default branch on the analysis date.

The detailed per-repository notes are in [`analysis/`](analysis/). This page is the summary.

| Repository | Licence (verified) | Language | Last commit | Decision |
|---|---|---|---|---|
| agentver/agentver | AGPL-3.0 platform; MIT CLI packages | TypeScript | 2026-04-03 | ADAPT designs, REFERENCE platform |
| open-coder-ai/chock | Apache-2.0 | Python | 2026-12-22 | ADAPT (primary design reference) |
| x0c/agentsync | LicenseRef-MITNC-1.0 (excludes Anthropic/Claude) | Go | 2026-12-21 | **REJECT; source not inspected** |
| majiayu000/harness | MIT | Rust | 2026-12-16 | REFERENCE-ONLY (+ small ADAPT) |
| falcosecurity/prempti | Apache-2.0 | Rust + Falco | 2026-11-30 | REFERENCE-ONLY |
| Ordo-Engine/Ordo | MIT | Rust | 2026-10-19 | REFERENCE-ONLY |
| open-policy-agent/opa | Apache-2.0 | Go | 2026-12-22 | REJECT as core engine |
| open-policy-agent/conftest | Apache-2.0 | Go | 2026-12-16 | INTEGRATE later (optional CI verifier) |
| semgrep/semgrep | LGPL-2.1 engine; registry rules licence separate | OCaml + Python | 2026-12-17 | INTEGRATE (subprocess, own rules) |
| OWASP/CheatSheetSeries | CC BY-SA 4.0 | Markdown | 2026-12-23 | IMPORT with attribution |
| OWASP/ASVS | CC BY-SA 4.0 | CSV/JSON exports | 2026-12-08 | IMPORT (citations `v5.0.0-x.y.z`) |
| OWASP/DevSecOpsGuideline | CC BY-SA 4.0 | Markdown | 2026-12-08 | IMPORT selectively + REFERENCE |
| github/awesome-copilot | MIT (some items Apache-2.0 / own terms) | Markdown | 2026-12-23 | INTEGRATE formats only |
| PatrickJS/awesome-cursorrules | CC0-1.0 | `.mdc` | 2026-05-30 | INTEGRATE format, REJECT content |
| anthropics/skills | Apache-2.0 per skill (one skill unlicensed) | SKILL.md | 2026-12-22 | INTEGRATE SKILL.md format |
| agentsmd/agents.md | MIT | Markdown spec | 2026-09-10 | INTEGRATE (canonical output) |

## The agentsync licence

`x0c/agentsync` is published under "MIT + NO CLAUDE License (MITNC-1.0)". Section 2 withholds every right to
access, copy, evaluate or use the work from Anthropic and from Claude-based products, and section 1 requires that
exclusion to flow down to derivative works. This analysis was performed by Claude, so I stopped after reading the
LICENSE and README and did not inspect its source. UESH contains no agentsync code, text or data. The licence is also
incompatible with an Apache-2.0 project and with UESH's target users (Claude Code is one of its adapters). If the team
wants a second opinion on even README-level reference, a reviewer who is not covered by the exclusion should decide.

## What shaped the design

- **chock** (Apache-2.0) is the closest match to the local side: policy bundles with provenance, a lock file holding
  source and artefact hashes, a managed block in `AGENTS.md`, and honest enforcement tiers (commit gate versus
  best-effort in-agent hook). UESH reimplements these ideas in its own schema. No code was copied.
- **OPA/Rego and Ordo** were rejected as the condition engine. Rego's "undefined" is not a tri-state UNKNOWN, an
  admin cannot read Rego generated from a visual builder, and both would add a binary to every developer machine. UESH
  uses a small typed JSON AST evaluated in pure Python with Kleene logic (`uesh_core/conditions.py`). The AST stays
  simple enough to transpile to Rego later, should anyone need OPA-side enforcement.
- **OPA signed bundles** informed the release format: a manifest of per-file SHA-256 hashes and a detached Ed25519
  signature, verified against keys pinned in the project.
- **Prempti and Ordo Guard** informed the deferred runtime-hook design: fail closed, deny over ask over allow, a
  monitor mode, and self-protection of policy files.
- **Semgrep** runs as a subprocess with a fixed argv and `--metrics off`, using UESH-authored rules shipped inside the
  harness package. Registry (`p/...`) rules are not bundled because their licence was not verified.
- **OWASP** content is CC BY-SA 4.0. Every knowledge document stores its licence, attribution and source; a release
  refuses a CC-BY document without attribution. The seven seed guides are original UESH text (Apache-2.0) that cites
  OWASP sources by URL, so no ShareAlike obligation is triggered. Importing actual cheat-sheet text would make those
  guides, and any agent file that embeds excerpts from them, Adapted Material under CC BY-SA 4.0.
