# 5. Database schema and ERD

Source of truth: `src/uesh_api/models.py` and `migrations/versions/0001_initial_schema.py` (25 tables).
`alembic check` reports no drift on SQLite or PostgreSQL 16. The migration was applied, downgraded to base and
re-applied on both.

Conventions: UUID primary keys (audit log uses a bigint sequence for chain order); timezone-aware UTC timestamps
(a TypeDecorator rejects naive datetimes); JSONB on PostgreSQL, JSON on SQLite; CHECK constraints on every state
column; explicit foreign keys; `revision` for optimistic concurrency; `content_hash` on every reviewed version.

```mermaid
erDiagram
  users ||--o{ user_roles : has
  users ||--o{ auth_sessions : opens
  rule_categories ||--o{ rules : groups
  rules ||--o{ rule_versions : versions
  rule_versions ||--o{ rule_knowledge_links : links
  knowledge_collections ||--o{ knowledge_documents : contains
  knowledge_documents ||--o{ knowledge_document_versions : versions
  knowledge_document_versions ||--o{ knowledge_chunks : indexed_as
  knowledge_document_versions ||--o{ rule_knowledge_links : linked_by
  rule_packs ||--o{ rule_pack_versions : versions
  rule_pack_versions ||--o{ rule_pack_items : pins
  rule_versions ||--o{ rule_pack_items : pinned_in
  agents ||--o{ agent_versions : versions
  rule_versions ||--o{ policy_exceptions : waived_by
  releases ||--o{ release_items : contains
  releases ||--o{ publish_jobs : published_by
  releases |o--o{ releases : parent_or_rollback_of
  users ||--o{ approvals : decides
  rule_versions ||--o{ approvals : reviewed_in
  knowledge_document_versions ||--o{ approvals : reviewed_in
  rule_pack_versions ||--o{ approvals : reviewed_in
  agent_versions ||--o{ approvals : reviewed_in
  releases ||--o{ approvals : reviewed_in
  policy_exceptions ||--o{ approvals : reviewed_in
```

| Table | Purpose | Notable constraints |
|---|---|---|
| `users`, `user_roles` | Accounts and code-defined roles | Email unique; role key CHECK; status `active`/`disabled` |
| `auth_sessions` | Opaque sessions | Stores SHA-256 of the token and of the CSRF token only; absolute and idle expiry |
| `login_attempts` | Rate limit (5 per 15 min per email+IP) | Indexed by key and time |
| `approvals` | Every review decision on anything reviewable, append-only | Typed nullable FKs to the six reviewable tables with a CHECK that exactly one is set; bound to the content hash reviewed |
| `rule_categories` | Hierarchical keys, e.g. `security.authorization` | Key pattern; unique |
| `rules`, `rule_versions` | Stable public ID; immutable approved versions | `(rule_id, version_no)` unique; state CHECK; JSON condition/checks/enforcement validated at the write boundary |
| `knowledge_collections`, `knowledge_documents`, `knowledge_document_versions` | Versioned guides with licence, attribution, source and import flags | `text_hash`, `content_hash`, `index_status` |
| `knowledge_chunks` | Heading-aware passages | PostgreSQL GIN index on `to_tsvector('english', search_text)` |
| `rule_knowledge_links` | Rule version → document version | Link type CHECK; unique per pair |
| `import_batches` | Preview → confirm/discard | File SHA-256, per-item errors and flags |
| `rule_packs`, `rule_pack_versions`, `rule_pack_items` | Layered packs pinning rule *versions* | Override may only be stricter (enforced in API and release validator) |
| `agents`, `agent_versions` | Security Agent profile | Role CHECK; tools from a closed list |
| `policy_exceptions` | Waivers | Project key, path globs, expiry ≤ 90 days, requester ≠ reviewer |
| `releases`, `release_items` | Immutable snapshot, hash, manifest SHA, git commit/tag | `release_items` has typed nullable FKs with a CHECK that exactly one is set |
| `publish_jobs` | Durable outbox | Idempotency key unique; lease; attempts; backoff; log |
| `audit_logs` | Append-only, hash-chained | `prev_hash` + `entry_hash`; PostgreSQL advisory lock serialises writers |

## Local SQLite (`.harness/session.db`)

`sessions`, `rule_resolutions`, `validation_runs`, `check_results`, `findings`, `attestations`, `context_memory`,
`token_usage` (`measurement_source = 'estimate_chars_div_4'`), `events`. No chat history, no file contents, and no
secrets: gitleaks runs with `--redact`. The `.harness/` directory carries its own `.gitignore` (`*`).

Not yet implemented from blueprint section 15.1: `agent_usage` (no native agent exposes the data in Phase 1).

## Integrity and transactions (migration 0002)

- **Normalization.** The schema is in third normal form. Each entity's identity lives in one table (`rules`,
  `knowledge_documents`, `rule_packs`, `agents`), and each change is an immutable row in its `*_versions` table.
  Many-to-many relationships use join tables (`rule_pack_items`, `rule_knowledge_links`, `release_items`,
  `user_roles`). JSON columns hold only opaque, validated documents that are never joined on: conditions, check
  bindings, audit details and release snapshots.
- **Relationships.** All 44 foreign keys declare their delete behaviour:
  - 38 are `RESTRICT`: authorship, review, categories, collections, versions, releases and exceptions. History is
    append-only and users are disabled, never deleted.
  - 6 are `CASCADE`, for owned children: sessions and roles of a user, pack items, rule-knowledge links, release
    items and knowledge chunks.

  Migration 0002 converted the 34 implicit `NO ACTION` keys. It works on PostgreSQL (by reflected constraint
  names) and on SQLite (batch table rebuilds), and it is reversible. Tested: upgrade, downgrade to base, upgrade
  again, then `alembic check`, on PostgreSQL 17 and SQLite.
- **Constraints.** Every lifecycle state is a `CHECK` constraint. Business keys are `UNIQUE`: rule IDs, document
  IDs, pack, agent and release keys, and version numbers per parent. A violation is returned as
  `409 CONSTRAINT_VIOLATION`.
- **Atomicity.** One request is one transaction, committed once. Handlers never commit inside a loop; the CI
  self-scan checks this with `uesh.python.commit-in-loop`. A failed request leaves no partial rows (tested).
- **Isolation.** PostgreSQL runs at `READ COMMITTED`. Lost updates on versions are prevented by optimistic locking
  in the database (`version_id_col` on `revision`, so updates carry `WHERE revision = <read>`). Publish jobs are
  claimed with `SELECT ... FOR UPDATE SKIP LOCKED`. Tested with two concurrent sessions: the second writer fails.
- **Durability.** PostgreSQL defaults are kept (synchronous commit and fsync on). Signed releases are also
  committed and tagged in the git registry.

## Review decisions (migration 0003)

Who may do what:

| Step | Who | Rule |
|---|---|---|
| Write or change a draft | Anyone with `rules.write`, `knowledge.write`, `packs.write` or `agents.write` (rule authors, the owner) | Only drafts are editable. Submitting locks the version and fixes its content hash. |
| Approve or reject | Anyone with `content.review` (security reviewers, the owner) | Never the author of that version, so the owner can approve anything someone else wrote. |
| Approve a release | `releases.review` | Never the person who built the candidate. |
| Approve an exception | `exceptions.review` | Never the person who requested it. |

Curated seed content is authored by a disabled system account ("UESH curated content (system)") that nobody can
sign in as, so the owner can review it. Instances seeded before that change can run
`uesh-admin reassign-seed-drafts` once. It moves only untouched, never-reviewed seed drafts, and it is audited.

How decisions are stored:

- Every decision is one append-only row in `approvals`, for all six reviewable kinds: rule, guide, pack and agent
  versions, releases and exceptions. Each row records the reviewer, the time, the note and the exact hash that was
  reviewed. For releases that is the snapshot hash. For exceptions it is a hash of the request.
- A typed, `RESTRICT` foreign key names the target, and `ck_approvals_one_target` requires exactly one. The
  database checks every reference; before 0003 it was a free-form `(entity_type, entity_version_id)` pair.
- The copied `reviewed_by`, `reviewed_at` and `review_note` columns were removed from the reviewed tables. The API
  still returns those fields, read from the latest decision, plus the full `approvals` history.
- Migration 0003 carries history both ways. Upgrade moves old rows to typed keys and turns release and exception
  decisions, which lived only in copied columns, into `approvals` rows. Downgrade restores the copies from the
  latest decision. Tested with real data: decisions survive down to 0002 and back up.
