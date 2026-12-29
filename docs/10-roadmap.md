# 10. Phase 1 roadmap

Status as of 2026-12-23. "Done" means implemented and covered by an automated test that passed. See
[STATUS.md](STATUS.md) for detail.

| Milestone | Status | Notes |
|---|---|---|
| M0 Foundation | Done | Repo layout, migrations, threat model, tests, CI workflow (not yet run on GitHub) |
| M1 Admin Control Plane | Done (UI not browser-tested) | Auth, roles, dashboard, rule registry, immutable versions, review |
| M2 Conditions & Knowledge | Done | DSL + preview, Markdown editor, safe import, search, document versions, links |
| M3 Security Agent Manager | Done | Profile, packs, permissions, budget, 18 curated seed rules with fixtures |
| M4 Release Pipeline | Done (local registry) | Snapshot, compile, sign, approval, publish worker, rollback; PR-based publishing deferred |
| M5 Local Security Runtime | Done | init/sync/verify/cache/resolve/adapters/check/report |
| M6 Review & Enforcement | Mostly done | Gate, attestations, review packet, exceptions, CI template; finding states beyond OPEN/ACCEPTED_EXCEPTION deferred |
| M7 Integration & Pilot | Started | Vertical slice passes end-to-end; no pilot on a real project; nothing deployed |

## Next, in order

1. **Browser E2E for the panel** (Playwright): login, rule create with condition preview, link a document,
   submit/review, build/approve/publish a release, exceptions, empty and error states.
2. **Run CI on GitHub** and fix whatever the Linux runners surface. The workflow has only been written, not run.
3. **Per-rule test cases + impact diff** (adapted from Ordo): example contexts with expected applicability, run at
   release validation; a pre-publish diff of applicability across sample profiles.
4. ~~**Dependency checks** (`pip-audit`, `npm audit`) as catalog validators so SEC-DEP-001 stops being
   guidance-only.~~ Done 2026-12-27 (Tier 1, below).
5. **Finding lifecycle** (FIX_PROPOSED → FIXED_PENDING_VERIFICATION → VERIFIED_FIXED, DISMISSED_AFTER_REVIEW) across runs.
6. **Rule library growth** toward 50–100 reviewed rules, each with a fixture, through the normal review flow.
7. **Deployment guide** for Neon + a small FastAPI host, with backup/restore tested.
8. **Optional:** Conftest as a second verifier in the registry repo; PR-based publishing via a scoped GitHub App;
   pgvector retrieval behind a measured benchmark; runtime tool-call hooks (Prempti/Ordo Guard design).

## Tier 1 (2026-12-27)

| Item | Status | Notes |
|---|---|---|
| Advisory AgentRunner (`harness review --run`, `harness check --ai-review`) | Done, tested with a fake agent CLI | Budget caps (input, output, time, cost) fail closed; results in `session.db` with `authoritative = 0`. A live `claude` run was **not** executed (it would send code and spend on a real account). The `codex` command line is **unverified** (codex not installed). `--network none` is enforced only on Linux with unprivileged user namespaces; elsewhere the review is refused. |
| pip-audit / npm audit validators bound to SEC-DEP-001 | Done, tested with recorded output and live (opt-in) | pip-audit reads pinned `requirements*.txt` only; poetry/uv/Pipfile/yarn/pnpm locks report NOT_RUN. Existing installs get the bindings as curated drafts (approval + release needed). |
| JS/TS Semgrep rules | Done | 15 rules (XSS, SQL/NoSQL/command injection, prototype pollution, dynamic code, TLS, weak hash, insecure randomness); fixtures for vulnerable and safe code; new SEC-PROTO-001. |

## Audit checklist rules (2026-12-29)

| Item | Status | Notes |
|---|---|---|
| 22 new security rules (91 in total) | Done, curated drafts | Plain-text passwords, password length, fail-closed permissions, function-level and read-only authorisation, shared master data, authenticated-by-default routes, segregation of duties, post-approval immutability, zip/spreadsheet bombs, CSV formula injection, stored HTML, SSTI and stored templates, CSRF, repository hygiene, history secrets, port isolation, API docs, proxy secret, backups. Mapping in [user-guide.md](user-guide.md#7-audit-checklist-rules-added-2026-12-29). |
| New built-in validators `repo.sensitive-files`, `compose.ports`, `gitleaks.history` | Done, tested | Deterministic, no admin-supplied commands or patterns. History runs only with `--all`. |
| 22 new Semgrep rules (Python 12, JS/TS 10) | Done | Annotated fixtures with vulnerable and safe code; the harness's own code scans clean. |
| Business-logic and authorisation rules | Guidance + opt-in tests | Seven rules need app-specific negative tests (`pytest.suite`, required: false): UNVERIFIED until a project declares the suite. SEC-CSV-001 and SEC-BACKUP-001 are guidance only. |

Out of scope for Phase 1: other specialist agents (categories exist, marked planned), Anti-Agentic Cyber Defense,
offensive testing.
