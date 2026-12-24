# 7. Admin Panel specification

`apps/admin-web`: React 19 + TypeScript (strict) + Vite 7, React Router 7, TanStack Query 5, react-markdown 10
(no raw HTML plugin). All dependency versions are pinned exactly in `package.json`; `npm audit --omit=dev` reported
0 vulnerabilities on 2026-12-23. In production the API serves the built files, so the SPA is same-origin and CORS
stays closed.

## Visual direction

The panel is a policy ledger, not a marketing dashboard. Cool paper (`#f4f6f8`), ink navigation (`#1b2430`) and
IBM Plex Sans/Mono. Colour is reserved for meaning: a teal **seal** for approved/verified/published, red for blocked
or rejected, amber for anything waiting on a human, slate blue for drafts and candidates. State "stamps" and content
hashes appear wherever a decision is made, because the hash is what a reviewer actually approves. The one emphatic
element is the Overview ledger row (live release, approved rules, knowledge, active exceptions). Everything else
stays quiet.

## Screens

| Screen | Route | What it does | API |
|---|---|---|---|
| Sign in | (unauthenticated) | Email/password with show/hide; uniform error for wrong user or password; the path a rule takes (write, review, sign, verify); links to the setup guide in English and Bangla | `POST /auth/login` |
| Setup guide | `/docs`, `/docs?lang=bn` (public) | Static English/Bangla guide: Docker and venv installs, connecting projects, keys and accounts, team hosting, troubleshooting, with copyable PowerShell and bash commands. Shows placeholders only, never real keys or passwords; makes no API calls | none |
| Overview | `/` | Live release, real counts, a "needs attention" list linking to queues, rules by severity, recent audit | `GET /dashboard`, `/integrations/registry/status` |
| Rules | `/rules` | Filter by text, category, severity, state, lifecycle; paginated | `GET /rules` |
| New rule | `/rules/new` | Full editor (below) plus ID and category | `POST /rules` |
| Rule detail | `/rules/:id[/v/:n]` | Edit the draft; read-only for other states; review panel; version timeline; field diff; history and approvals; new version; archive | `GET/PATCH/POST /rules/...` |
| Knowledge | `/knowledge` | Full-text search (drafts optional for writers/reviewers); documents list with import-warning stamps | `POST /knowledge/search`, `GET /knowledge/documents` |
| Document | `/knowledge/:id[/v/:n]` | Markdown editor with live preview; licence, attribution, source; flags; linked rules; review | `/knowledge/documents/...` |
| Import | `/knowledge/imports` | Upload → preview (errors, flags, hash) → choose items → import as drafts, or discard | `/imports...` |
| Rule packs | `/packs`, `/packs/:key` | Layered packs pinning rule versions; override can only be stricter (the select offers only stricter modes) | `/packs...` |
| Agents | `/agents`, `/agents/new`, `/agents/:key` | List of every agent (security, backend/API, OOP, database, system design) with role, packs and approval state. Create form limited to the roles that ship now. Detail: instructions, packs, collections, review stages, allowed tools (closed list), always-prohibited actions, budget, model mode, versions, review, and the rules the agent owns from approved pack versions | `/agents...`, `/agents/{key}/coverage` |
| Validators | `/validators` | Read-only catalog: tool, minimum version, settings, limitations, usage | `GET /validators` |
| Releases | `/releases`, `/releases/:id` | Build candidate; diff from parent; contents; approve the snapshot hash; publish with confirmation; job log with retries; roll back | `/releases...` |
| Exceptions | `/exceptions` | Request (approved, waivable rules only; ≤ 90 days; path globs); approve/reject with a note; revoke | `/exceptions...` |
| Audit log | `/audit` | Filter; expand details; verify the hash chain | `/audit-logs...` |
| Users and roles | `/users` | Add users, toggle roles, disable (ends sessions) | `/users`, `/roles` |

### Rule editor

1. **Directive**: name, directive, rationale, severity, priority, technologies, tags.
2. **When it applies**: a visual condition builder (all/any groups, exclusions, typed fact/operator/value rows, with
   operators limited to those valid for the field type) next to a live preview against three sample profiles that
   shows TRUE/FALSE/UNKNOWN and the unknown facts. A JSON view is validated by the server before it is applied.
3. **Enforcement**: block/review/warn, mandatory, waivable, manual review. A warning appears when a critical
   mandatory rule is waivable, because the release would be refused.
4. **Trusted checks**: choose a catalog validator, mark required, and edit its typed settings. The server validates the
   settings on blur and the panel lists the allowed keys. There is no command field.
5. **Knowledge and references**: link document versions (draft links are allowed while drafting but block the
   release), sources (https only), good/bad examples, and an implementation guide with a sanitised preview.

## Security properties of the client

- No token in JavaScript-readable storage. The session cookie is HttpOnly. The CSRF token is read from its cookie
  and sent as a header.
- Hiding a button is for usability only. Every permission is enforced by the API, and the panel never infers
  authority from the UI.
- Markdown renders without raw HTML, and react-markdown strips unsafe URL schemes.
- Strict CSP from the server: `script-src 'self'; style-src 'self'; frame-ancestors 'none'`. React's `style`
  props go through the CSSOM, which that policy permits.
- Destructive or outward actions (publish, rollback, revoke, disable user) need an inline confirmation.

## Verification status

- `tsc -b` (strict) passes and `vite build` succeeds.
- `scripts/smoke_panel.py` passed against the running server. It exercised the same calls the panel makes, from login,
  through cookie and CSRF enforcement, review of all seed content, a candidate, the release manager being refused
  approval, the reviewer's approval and publication, to the dashboard and audit chain verification.
- Docker Compose: `scripts/smoke_panel.py` (owner mode) passed through the nginx proxy against the containerised API,
  worker and PostgreSQL 17: owner bootstrap, new reviewer and release manager, approval of 13 guides, 68 rules,
  9 packs and 5 agents, signed publication, and the agents' rule coverage. CI repeats this on every push.
- **Not done:** a browser-driven UI test. The browser automation available here could not reach the local server, so
  no screen was clicked through or screenshotted. A Playwright suite is the next item in the roadmap.
