# 6. API specification

Base path `/api/v1`. The machine-readable contract is [`openapi.json`](openapi.json), exported from the running
application. Interactive docs (`/api/docs`) are available outside production only.

## Conventions

- **Auth.** `POST /auth/login` sets `uesh_session` (HttpOnly, SameSite=Strict, Path=/api) and `uesh_csrf`
  (readable). Every unsafe method must send `X-CSRF-Token` equal to the `uesh_csrf` cookie. Sessions expire after
  60 idle minutes or 8 hours, whichever comes first.
- **Bodies** reject unknown fields (`extra=forbid`). A misspelled field is a 422, never silently ignored.
- **Errors** use one envelope: `{"error": {"code", "message", "request_id", "details"}}`. Unhandled errors return a
  generic 500 with the request id; stack traces never leave the server.
- **Pagination**: `page` (1..10000) and `page_size` (1..100); responses are `{items, total, page, page_size}`.
- **REST**: resources are plural nouns under a versioned prefix (`/api/v1`). Methods carry the action, and GET
  never changes data (checked by `uesh.python.get-with-side-effects` in CI). Non-CRUD state transitions are POST
  sub-resources (`/versions/{n}/submit`, `/releases/{id}/publish`). Creates return `201` with a `Location` header
  that resolves with GET; asynchronous publishing returns `202`; logout and password change return `204`.
- **Concurrency**: edits send the version's `revision`. The application checks it, and the database enforces it as
  well: every version UPDATE carries `WHERE revision = <read>` (SQLAlchemy `version_id_col`). A concurrent writer
  therefore gets `409 VERSION_CONFLICT` and cannot silently overwrite another edit.
- **Transactions**: each request is one transaction that commits once or rolls back. A database constraint
  violation (unique, foreign key, check) is `409 CONSTRAINT_VIOLATION`, with no database details in the body.
- **Relationships**: every foreign key declares its delete behaviour. History references are `RESTRICT`, so
  approved versions, releases and audit subjects cannot be deleted from under their references. Owned children
  (sessions, roles, pack items, links, release items, chunks) are `CASCADE` (migration 0002).
- **Catalogs** (`/packs`, `/agents`, `/rule-categories`, `/knowledge/collections`, `/roles`, `/validators`) are
  returned whole. They are small, governance-bounded sets. Everything that grows with use is paginated: rules,
  documents, users, releases, exceptions, imports and audit logs.
- **Review** sends the `content_hash` the reviewer saw. The server recomputes it, and a mismatch is
  `409 CONTENT_TAMPERED`. Self-approval is `403 SELF_APPROVAL_FORBIDDEN`.
- **Publish** requires an `Idempotency-Key` header (8–100 chars). A replay returns the original job with `200`.
- **Denials** (401/403) are written to the audit log in their own transaction.

## Key error codes

`VERSION_CONFLICT`, `CONSTRAINT_VIOLATION`, `CONTENT_TAMPERED`, `INVALID_TRANSITION`, `SELF_APPROVAL_FORBIDDEN`, `NON_WAIVABLE`,
`RELEASE_INVALID` (release validator errors in `details`), `RULE_EXISTS`, `RULE_ARCHIVED`, `IMPORT_FINALISED`,
`PAYLOAD_TOO_LARGE`, `TOO_MANY_ATTEMPTS` (429), `CSRF_FAILED`, `UNAUTHENTICATED`, `FORBIDDEN`, `NOT_FOUND`.

## Endpoints and required permission

Generated from the route table (78 operations, including the two health checks that are not in the OpenAPI document). "signed in" means any valid session; "public" routes are the only
ones reachable without a session, and `tests/api/test_auth_rbac.py` fails if any other route is.

| Method | Path | Permission |
|---|---|---|
| GET | `/api/health/live` | public |
| GET | `/api/health/ready` | public |
| POST | `/auth/login` | public |
| POST | `/auth/refresh` | signed in |
| POST | `/auth/logout` | signed in |
| GET | `/auth/me` | signed in |
| POST | `/auth/change-password` | signed in |
| GET | `/roles` | read |
| GET | `/users` | users.manage |
| POST | `/users` | users.manage |
| GET | `/users/{user_id}` | users.manage |
| PATCH | `/users/{user_id}` | users.manage |
| GET | `/rule-categories` | read |
| POST | `/rule-categories` | rules.write |
| GET | `/rules` | read |
| POST | `/rules` | rules.write |
| GET | `/rules/{public_id}` | read |
| GET | `/rules/{public_id}/versions/{version_no}` | read |
| GET | `/rules/{public_id}/versions/{version_no}/diff` | read |
| POST | `/rules/{public_id}/versions` | rules.write |
| PATCH | `/rules/{public_id}/versions/{version_no}` | rules.write |
| POST | `/rules/{public_id}/versions/{version_no}/submit` | rules.write |
| POST | `/rules/{public_id}/versions/{version_no}/review` | content.review |
| POST | `/rules/{public_id}/archive` | rules.write |
| POST | `/rules/{public_id}/unarchive` | rules.write |
| GET | `/conditions/fields` | read |
| POST | `/conditions/validate` | read |
| POST | `/conditions/evaluate` | read |
| GET | `/knowledge/collections` | read |
| POST | `/knowledge/collections` | knowledge.write |
| GET | `/knowledge/documents` | read |
| POST | `/knowledge/documents` | knowledge.write |
| GET | `/knowledge/documents/{public_id}` | read |
| GET | `/knowledge/documents/{public_id}/versions/{version_no}` | read |
| POST | `/knowledge/documents/{public_id}/versions` | knowledge.write |
| PATCH | `/knowledge/documents/{public_id}/versions/{version_no}` | knowledge.write |
| POST | `/knowledge/documents/{public_id}/versions/{version_no}/submit` | knowledge.write |
| POST | `/knowledge/documents/{public_id}/versions/{version_no}/review` | content.review |
| POST | `/knowledge/search` | read |
| POST | `/imports` | imports.write |
| GET | `/imports` | read |
| GET | `/imports/{batch_id}` | read |
| POST | `/imports/{batch_id}/confirm` | imports.write |
| POST | `/imports/{batch_id}/discard` | imports.write |
| GET | `/packs` | read |
| GET | `/packs/{key}` | read |
| POST | `/packs` | packs.write |
| POST | `/packs/{key}/versions` | packs.write |
| PATCH | `/packs/{key}/versions/{version_no}` | packs.write |
| POST | `/packs/{key}/versions/{version_no}/submit` | packs.write |
| POST | `/packs/{key}/versions/{version_no}/review` | content.review |
| GET | `/agents/meta` | read |
| GET | `/agents` | read |
| GET | `/agents/{key}` | read |
| GET | `/agents/{key}/coverage` | read |
| POST | `/agents` | agents.write |
| POST | `/agents/{key}/versions` | agents.write |
| PATCH | `/agents/{key}/versions/{version_no}` | agents.write |
| POST | `/agents/{key}/versions/{version_no}/submit` | agents.write |
| POST | `/agents/{key}/versions/{version_no}/review` | content.review |
| GET | `/validators` | read |
| POST | `/validators/validate-config` | read |
| GET | `/releases` | read |
| POST | `/releases` | releases.create |
| GET | `/releases/{release_id}` | read |
| POST | `/releases/{release_id}/review` | releases.review |
| POST | `/releases/{release_id}/publish` | releases.publish |
| GET | `/publish-jobs/{job_id}` | read |
| POST | `/releases/{release_id}/rollback-candidates` | releases.create |
| GET | `/integrations/registry/status` | read |
| GET | `/exceptions` | read |
| POST | `/exceptions` | exceptions.request |
| GET | `/exceptions/{exc_id}` | read |
| POST | `/exceptions/{exc_id}/review` | exceptions.review |
| POST | `/exceptions/{exc_id}/revoke` | exceptions.review |
| GET | `/audit-logs` | audit.read |
| GET | `/audit-logs/verify` | audit.read |
| GET | `/dashboard` | read |

The SPA fallback `GET /{path}` serves `index.html` for client routes; it carries no data.

## Permissions by role

| Permission | owner | rule_author | security_reviewer | release_manager | auditor |
|---|---|---|---|---|---|
| read | yes | yes | yes | yes | yes |
| rules/knowledge/imports/packs/agents.write | yes | yes | | | |
| content.review | yes | | yes | | |
| exceptions.request | yes | yes | | | |
| exceptions.review | yes | | yes | | |
| releases.create / releases.publish | yes | | | yes | |
| releases.review | yes | | yes | | |
| audit.read | yes | | yes | | yes |
| users.manage / settings.manage | yes | | | | |

Even with every permission, an owner cannot approve their own content, release candidate or exception.
