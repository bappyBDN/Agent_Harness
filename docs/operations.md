# Operations

How to run the UESH control plane (API, publish worker, admin panel) and the local `harness` CLI.

## Run everything with Docker Compose

Requirements: Docker Engine with Compose v2.

1. Create `.env` in the repository root. It is git-ignored, and so is any `.env.*` file. Never commit real values.

   | Variable | Required | Meaning |
   |---|---|---|
   | `POSTGRES_PASSWORD` | yes | Password for the bundled PostgreSQL container. Use letters and digits only, because it is placed inside a connection URL. |
   | `UESH_BOOTSTRAP_OWNER_EMAIL` | first run | Email of the first owner, created only while the database has no users. |
   | `UESH_BOOTSTRAP_PASSWORD` | first run | That owner's password: at least 12 characters, and not containing the part of the email before the @. Remove it from `.env` after the first start. |
   | `UESH_COMPOSE_DATABASE_URL` | no | External PostgreSQL, for example Neon: `postgresql+psycopg://USER:PASSWORD@HOST/DB?sslmode=require`. When set, the bundled database is not used. |
   | `UESH_SEED_FLAG` | no | `--seed` (default) loads the curated rules, guides, packs and agents as drafts. `--no-seed` skips them. |
   | `UESH_WEB_PORT` | no | Admin panel port on 127.0.0.1 (default 8080). |
   | `UESH_REGISTRY_REMOTE` | no | Git remote the publisher pushes release tags to. Leave it empty to keep releases local. |

2. Start the stack:

   ```sh
   docker compose up -d --build
   docker compose logs setup     # migrations, signing key, owner, seed summary
   ```

3. Open http://localhost:8080 and sign in as the owner.

### Services

| Service | Role |
|---|---|
| `db` | PostgreSQL 17 on the internal `backend` network only. Data is kept in the `pgdata` volume. |
| `setup` | One-shot job that runs `uesh-admin bootstrap`. It is idempotent: migrate, create the release signing key if it is missing, create the first owner if no users exist, then load the seed drafts. |
| `api` | FastAPI on port 8000. The port is not published, so only `nginx` can reach it. The container runs read-only as uid 10001 with every capability dropped. |
| `worker` | Publish worker (`uesh-admin worker`). It signs approved releases, then commits and tags them in the git registry on the `uesh-var` volume. |
| `nginx` | nginx serving the built admin panel. It reverse-proxies `/api/` to the API, so the browser sees a single origin. It also sets the security headers, applies the 3 MiB upload limit, and overwrites `X-Forwarded-For` so clients cannot spoof their address. Bound to 127.0.0.1 only. |

The `uesh-var` volume holds the release signing private key (`keys/release_signing.pem`) and the policy registry. Back it up. Anyone with the private key can sign releases that projects trust.

### First steps in the panel

The seed content arrives as **drafts authored by a disabled system account** ("UESH curated content (system)").
Nobody can sign in as it, so the owner, or any security reviewer, can approve the drafts without breaking the
no-self-approval rule:

1. As the owner, submit the seeded rules, guides, packs and agents for review, then approve them. The owner holds
   every permission. For separation of duties, create a `security_reviewer` under **Users** and let them approve.
2. Create a `release_manager` under **Users**. The release manager creates a release candidate.
3. The owner or a reviewer approves the candidate. Its creator cannot.
4. The release manager publishes it, and the worker signs it.
5. Get the public key to pin in projects:

   ```sh
   docker compose exec api uesh-admin public-key
   ```

### Day-to-day commands

```sh
docker compose exec api uesh-admin verify-audit      # check the audit hash chain
docker compose run --rm setup uesh-admin create-owner --email you@example.com   # only while no users exist
docker compose down                                   # stop (volumes kept)
docker compose down -v                                # stop and DELETE the database and signing key
```

### Cookies and HTTPS

Session cookies are `Secure`. Browsers accept Secure cookies on `http://localhost`, so the default setup works locally. For any other host name, put HTTPS in front of the `nginx` service (or terminate TLS in it). Login will silently fail over plain HTTP on a LAN address, because the browser drops the cookie. `UESH_COOKIE_SECURE=false` exists only for local debugging, and production refuses it.

## Run without Docker (development)

```sh
python -m venv .venv && .venv/Scripts/pip install -r requirements.lock && .venv/Scripts/pip install -e .
.venv/Scripts/python scripts/dev_bootstrap.py       # SQLite in var/, dev users, seed drafts
UESH_COOKIE_SECURE=false .venv/Scripts/python -m uvicorn uesh_api.main:app_factory --factory --port 8000
cd apps/admin-web && npm ci --ignore-scripts && npm run dev   # http://localhost:5173
```

`dev_bootstrap.py` refuses to run when `UESH_ENVIRONMENT=prod`. It writes random dev passwords to `var/dev-credentials.txt`, which is git-ignored.

## Pinned scanners for the local harness and tests

The end-to-end test and `harness check` use pinned tools:

| Tool | Version | Location |
|---|---|---|
| gitleaks | 8.30.0 | `.tools/bin/` (release archive verified by SHA-256) |
| semgrep | 1.190.0 | `.tools/venv` |
| bandit | 1.9.4 | `.tools/venv` |

CI installs the same versions (see `.github/workflows/ci.yml`). Tests that need them are **skipped, not passed**, when they are missing.

## Agents in a project

```yaml
# harness.yaml
policy:
  agents: [security-agent, backend-api-agent, oop-agent, database-agent]
  packs: [security-web-api, engineering-backend-api, engineering-oop, engineering-database]
```

```sh
harness sync --latest
harness adapters install                 # AGENTS.md / CLAUDE.md get one section per enabled agent
harness plan --agent backend-api-agent --task "Add a paginated orders endpoint"
harness check
```

Every plan includes all mandatory security directives, whichever agent is selected.
