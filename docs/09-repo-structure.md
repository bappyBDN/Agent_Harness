# 9. Repository structure

```text
.
├── Universal_Engineering_Harness_Master_Blueprint.md      v1.0 (kept unchanged)
├── Universal_Engineering_Harness_Master_Blueprint_v2.md   v2.0 (this implementation's spec)
├── README.md  AGENTS.md  pyproject.toml  requirements.lock  alembic.ini  .gitignore
├── src/
│   ├── uesh_core/        shared, pure: conditions, schema, canonical, release, resolver, gate, signing,
│   │                     validators_catalog, chunking
│   ├── uesh_api/         FastAPI control plane
│   │   ├── main.py       app factory, security headers, SPA serving, worker lifespan
│   │   ├── config.py db.py models.py security.py deps.py errors.py audit.py
│   │   ├── manage.py     `uesh-admin` operator CLI (migrate, create-owner, keys, seed, worker, verify-audit)
│   │   ├── seed.py       loads curated content through the same validation as the API, as drafts
│   │   ├── routers/      auth, rules, knowledge, policy (packs/agents/validators), governance
│   │   └── services/     lifecycle, artifacts (ORM → artefact + hashing), knowledge, releases (+ worker)
│   └── uesh_cli/         `harness` local runtime
│       ├── main.py       commands
│       ├── config.py     harness.yaml / harness.lock models
│       ├── sync.py       git mirror, export, verify, atomic activate
│       ├── runners.py    tool execution and per-binding results
│       ├── rulesets/     UESH-authored Semgrep rules (Apache-2.0)
│       ├── context.py    plan builder + local FTS5 guide index
│       ├── adapters.py   AGENTS.md / CLAUDE.md / SKILL.md / Cursor / Copilot managed output
│       ├── detect.py session.py report.py
├── migrations/           Alembic (0001 initial schema with PostgreSQL-only GIN index; 0002 explicit RESTRICT FKs)
├── seed/security/        18 rules, 7 guides, 4 packs, Security Agent, categories, collections (original text)
├── seed/engineering/     25 rules, 3 guides, 3 packs, Backend/API, OOP and Database agents
├── docker/               api.Dockerfile, web.Dockerfile (nginx), nginx.conf
├── docker-compose.yml    db, setup (bootstrap), api, worker, nginx
├── apps/admin-web/       React + TS + Vite admin panel
├── tests/
│   ├── core/             condition truth tables, release determinism/tamper, resolver, gate
│   ├── api/              auth/RBAC/CSRF, lifecycle, imports, packs/agents, release slice, audit chain
│   ├── e2e/              admin → publish → sync → check → remediate, with real tools and git
│   ├── cli/              bundled Semgrep rulesets against annotated fixtures
│   └── fixtures/semgrep/ inputs for ruleset tests
├── scripts/              dev_bootstrap.py, smoke_panel.py
├── templates/github-actions/   policy-registry-verify.yml, project-security-gate.yml
├── .github/workflows/ci.yml    tests (SQLite + PostgreSQL), migrations, self-scan, admin-web build, compose smoke
└── docs/                 deliverables 1–12, analysis/, openapi.json, STATUS.md, operations.md, decisions.md
```

Not committed: `var/` (local DB, registry, keys, dev credentials), `.venv/`, `.tools/` (pinned scanners),
`node_modules/`, `dist/`, `.harness/` in projects.

## A project using the harness

```text
your-app/
├── harness.yaml        facts, policy source, pinned release, trusted keys, packs, test suites, tools
├── harness.lock        release key, manifest SHA-256, key fingerprint, commit, adapter hashes
├── AGENTS.md / CLAUDE.md          user content + a UESH managed block
├── .claude/skills/uesh-security/SKILL.md
└── .harness/           (git-ignored) cache/, context/, reports/, review/, session.db
```
