# 4. Optimised architecture

A modular monolith: one Python distribution (`uesh`) with three import packages and a separate React app.

```
uesh_core   pure, dependency-light, no I/O except what callers pass in
  ├─ conditions   typed AST, validation limits, Kleene evaluation, globbing
  ├─ schema       artefact models (rule, pack, agent, guide, exception, manifest)
  ├─ canonical    canonical JSON, normalisation, SHA-256
  ├─ release      snapshot → deterministic files → manifest → signature; verifier
  ├─ resolver     packs + layers + facts + exceptions → decisions per rule
  ├─ gate         check results + resolutions + attestations → rule outcomes → gate
  ├─ signing      Ed25519
  ├─ validators_catalog  the only validators that exist, with typed configs
  └─ chunking     heading-aware Markdown chunking (shared by API and CLI)

uesh_api    FastAPI control plane (authoring authority)        depends on uesh_core
uesh_cli    Typer local harness (runs on developer/CI hosts)   depends on uesh_core, never on uesh_api
apps/admin-web  React + TypeScript + Vite SPA, served by the API in production
```

Keeping the evaluator, schema, compiler and verifier in one shared core means the panel's preview, the release
validator and the local resolver cannot disagree.

## Trust boundaries and data flow

```mermaid
flowchart LR
  subgraph Control plane
    B[Browser: admin SPA] -- HttpOnly session + CSRF --> A[FastAPI]
    A --> P[(PostgreSQL / Neon)]
    W[Publish worker] --> P
    W -- signs with private key --> R[(Registry git repo)]
  end
  R -- git fetch (https or local path, hooks disabled) --> S[harness sync]
  subgraph Developer machine / CI
    S -- verify signature + hashes --> C[(Verified cache)]
    C --> RS[Resolver]
    F[harness.yaml facts] --> RS
    RS --> AD[Adapters: AGENTS.md, CLAUDE.md, ...]
    RS --> CK[harness check]
    CK -- fixed argv, no shell --> T[gitleaks / semgrep / bandit / pytest]
    CK --> E[(.harness/session.db + reports)]
  end
```

| Boundary | Crossing | Control |
|---|---|---|
| Browser → API | Every request | Session cookie (HttpOnly, SameSite=Strict, Path=/api), CSRF header on unsafe methods, permission per route (a test asserts every non-allowlisted route returns 401 without a session) |
| API → DB | Writes | Pydantic models with `extra=forbid`; content validated through the same artefact models that ship |
| Worker → registry | Publish | Only approved snapshots; deterministic files; signed manifest; tag `release/<key>`; push only if a remote is configured |
| Registry → project | Sync | Trusted keys pinned locally; signature, per-file hashes, file allowlist, no symlinks, schema, snapshot hash; atomic swap; re-verified on every use |
| Release data → agent | Instructions | Only directives from approved, signed releases; guide excerpts quoted as reference material |
| Harness → tools | Execution | Catalog validators only; fixed argv; `shell=False`; minimal environment; timeouts; output caps; scans a staged copy of in-scope files |
| Project → outside | Evidence | Nothing leaves the machine. No phone-home; the dashboard shows `project_compliance: null` by design |

## Lifecycles

- **Content** (rules, documents, packs, agents): `draft → in_review → approved | rejected`. An approved version is
  immutable; a change is a new version. Only one open draft per entity. Approval binds to the content hash, which is
  recomputed at review time.
- **Release**: `candidate → approved → publishing → published → superseded`, or `rejected`, or `failed` (retryable).
- **Exception**: `requested → approved | rejected`, then `revoked` or expired. At most 90 days.
- **Local**: `sync` (fetch, verify, activate), then `plan`, `check`, `report`, `attest`, `review`.

## Failure behaviour (as implemented)

| Failure | Behaviour |
|---|---|
| Registry unreachable or release invalid | Keep the last verified release; exit 5 with "OFFLINE/STALE" and the policy age |
| Cache tampered after sync | Every command re-verifies; tampering exits 4 with the verification errors |
| Scanner missing / too old | `NOT_RUN` / `CHECK_ERROR`; a required check makes the gate INCOMPLETE (exit 3) |
| Publish fails mid-way | Job stays queued with exponential backoff; an existing tag is verified and reconciled, never duplicated |
| Duplicate publish click | The same Idempotency-Key replays the existing job |
| Unknown project facts | Mandatory rules `APPLIED_CONSERVATIVELY`; optional ones `UNKNOWN_NOT_APPLIED` and listed in the report |

## Deployment shape (Phase 1)

One small FastAPI process (worker in-process, or `uesh-admin worker` separately) serving the built SPA from
`apps/admin-web/dist`, with PostgreSQL (Neon) as the database and a git repository as the registry. Nothing was
deployed as part of this work.
