# Deploying on Render

`render.yaml` describes the whole control plane as a Render Blueprint. Nothing is created until you apply it.

## What it creates

| Resource | What it is |
|---|---|
| `uesh` web service (Docker, `docker/render.Dockerfile`) | Admin panel, API and publish worker in one container. The panel is built into the image and served by the API, so they share one origin; session cookies and CSRF protection depend on that. |
| `uesh-data` disk, 1 GB at `/var/data` | The release signing key (`keys/`) and the policy registry. Required: without it every deploy would create a new key and every connected project would stop trusting the releases. |
| `uesh-db` PostgreSQL 17 | The database. `ipAllowList: []` allows no connections from the internet; only services in your Render account can reach it. |

The disk needs a paid instance type (starter or above), and the database plan is paid. Change the plans in
`render.yaml` or in the dashboard.

## Steps

1. Try the same image locally, using its own database and data volume on port 8081:
   `docker compose --env-file var/compose.env --profile single up --build single`
2. In Render: **New > Blueprint**, then pick this repository.
3. Enter the values Render asks for: `UESH_BOOTSTRAP_OWNER_EMAIL` and `UESH_BOOTSTRAP_PASSWORD`. The password needs
   at least 12 characters. These are stored in Render, never in git. The owner account is created only while the
   database has no users.
4. Wait for the first deploy. On start-up the container:
   - runs the migrations;
   - creates the signing key on the disk;
   - creates the owner;
   - loads and approves the curated rules (`UESH_APPROVE_CURATED=true`);
   - publishes the first signed release.
5. Sign in at the service URL, then copy the release public key from **Releases**.

## How it runs

- The container starts as root only to give the `uesh` user the mounted disk, then drops root (`setpriv`). The
  server runs as uid 10001 with no capabilities.
- `UESH_ENVIRONMENT=prod`: secure cookies, PostgreSQL and the two-person rule are enforced at start-up, and
  `/api/docs` is not served.
- The allowed browser origin is set from `RENDER_EXTERNAL_URL` unless `UESH_CORS_ORIGINS` is given.
- A `postgresql://` URL from Render works as is; the app switches it to the bundled psycopg driver.

## Connecting projects

Projects verify releases from a git registry. The registry on the Render disk cannot be reached from developer
machines.
1. Create an empty private git repository for releases.
2. Add `UESH_REGISTRY_REMOTE` (its https URL, with a token that can push) in the Render dashboard. The worker then
   pushes every signed release there.
3. Developers run:
   `harness setup --source https://<git host>/<org>/<registry>.git --trusted-key <release public key>`

## Limits

- The API takes the client address from the `X-Forwarded-For` header set by Render's proxy. If a client can put
  its own value in front of that header, the per-address sign-in limits can be bypassed. The per-account limit (50
  failures in 15 minutes) and the per-email-and-address limit still apply, and every attempt costs an Argon2 check.
- One instance only: the publish worker runs inside the API process. Do not scale the service to more than one
  instance.
- Back up the disk's `keys/release_signing.pem`. Losing it means a new key that every project has to pin again.
