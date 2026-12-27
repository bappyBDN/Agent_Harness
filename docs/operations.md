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
   | `UESH_SEED_FLAG` | no | `--seed` (default) loads the curated rules, guides, packs and agents. `--no-seed` skips them. |
   | `UESH_APPROVE_CURATED` | no | `true` (default): the owner approves the curated content at install and the first signed release is published, each approval recorded under the owner's name. `false`: it stays as drafts for review in the panel. |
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

The `uesh-keys` volume holds the release signing private key (`release_signing.pem`). It is mounted only into the `setup` and `worker` containers; the internet-facing `api` container reads only the public key (`uesh-var/keys/release_signing.pub`). The `uesh-var` volume holds the policy registry. Back up both. Anyone with the private key can sign releases that projects trust. Installs from before this change kept the key in `uesh-var`; `setup` moves it to `uesh-keys` on the next start.

### First steps in the panel

With `UESH_APPROVE_CURATED=true` (the default), the setup job approves the curated content as the owner and
publishes the first signed release, so projects can connect straight away. Later UESH versions that add rules are
approved the same way on the next start, or with `docker compose exec api uesh-admin approve-curated
--reviewer-email you@example.com`. Only content the system account wrote and nobody edited is approved; anything a
person wrote or changed still needs a normal review. The rest of this section is the manual path
(`UESH_APPROVE_CURATED=false`).

**Updates to shipped content.** When a later UESH version changes a curated rule, guide, pack or agent (for example
a new deterministic check bound to a rule), the next start creates a new **draft version** of it, authored by the
system account. Approved versions are never modified. This only happens for content that only the system account
ever wrote and that has no open draft. One exception: a pack a person saved again with exactly the shipped rules,
pinning only system-authored rule versions, still follows new rule versions. A pack whose rule list someone changed
is never updated. The new drafts then go through `approve-curated` (or a normal review) and a new signed release
like everything else. Run `harness setup --update` in each project to move to it.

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
docker compose exec api uesh-admin set-superadmin --email you@example.com   # the only active owner; disables other accounts
docker compose exec api uesh-admin set-superadmin --email you@example.com --keep-others   # reset a password only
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
| pip-audit | 2.10.1 | `.tools/venv` (SEC-DEP-001, Python manifests) |
| npm | 7+ (from Node.js 18+) | `PATH` (SEC-DEP-001, `package-lock.json`) |

`harness` looks for each scanner in this order: `tools:` in the project's `harness.yaml` (absolute paths outside the project only), the folder named by `UESH_TOOLS_DIR` (absolute path; `bin/`, `venv/Scripts/` or `venv/bin/`), this repository's own `.tools/`, then `PATH`. A scanner is never taken from the project being checked, and in CI (`UESH_TRUSTED_KEYS` set) the `harness.yaml` scanner paths are ignored because that file comes from the pull request. `harness doctor` shows which one is used.

Dependency audits need network access to the advisory services; offline they report CHECK_ERROR, never PASS. See
[user-guide.md](user-guide.md#2-dependency-audits-sec-dep-001) for proxies and air-gapped networks.

Language-bound rules (for example SEC-INJ-001) use the declared `languages` plus those found in the repository, so a project set up before it had code still gets them once code is added.

CI installs the same versions (see `.github/workflows/ci.yml`). Tests that need them are **skipped, not passed**, when they are missing.

## Add the harness to a project

One command, in the project folder:

```sh
pip install "uesh @ git+https://github.com/bappyBDN/Agent_Harness.git@<commit>"
harness setup --source <registry> --trusted-key <release public key>
```

The admin panel shows the exact command, with the key filled in, under **Releases > Connect a project**. With the
Docker stack, the registry lives inside the container, so copy it out first (and again after each release):

```sh
docker compose cp api:/app/var/policy-registry/. ./policy-registry
```

`harness setup` does five things and prints each one:

1. **git.** Initialises a repository if there is none; `harness check` compares your changes with git.
2. **Config.** Creates `harness.yaml`. The project key comes from the folder name, and the stack facts it can read
   from `pyproject.toml`, `requirements*.txt`, `package.json` or `go.mod`. It never runs project code.
3. **Policy.** Downloads the newest published release and verifies its signature against the key you gave. It
   enables every agent in the release (security first) and every pack they use. Rule conditions then decide what
   applies from your facts.
4. **Agent files.** Detects the coding agents you use (from `CLAUDE.md`, `.claude/`, `AGENTS.md`, `.cursor/` and
   the `claude` and `codex` commands; Claude Code and Codex when none are found). It writes `CLAUDE.md`, the Claude
   Code skill `.claude/skills/uesh-policy/SKILL.md` and `AGENTS.md`. Only UESH's own marked block is written;
   existing text in those files is kept. A file at the skill's path that UESH did not write is left alone unless
   you pass `--force`.
5. **Scanners.** Reports any missing gitleaks, semgrep or bandit, with the pinned install command. Their checks
   show NOT_RUN until installed, never PASS.

The registry location and public key are remembered per user (`%APPDATA%\uesh\connection.yaml` on Windows,
`~/.config/uesh/connection.yaml` elsewhere), so the next project needs only `harness setup`. A remembered key is
only used to create a new `harness.yaml`; it never changes what an existing project trusts.

Run `harness setup` again at any time. It keeps your `harness.yaml` choices and pinned release, refreshes the agent
files and repairs anything missing. `harness setup --update` moves to the newest release and keeps the project's agent and pack choice; when the release adds agents or packs the project has not enabled, it lists them with the command that enables them. Options: `--agents`,
`--packs` and `--adapter` narrow the defaults; `--no-remember` skips saving the connection.

Then fill in the facts `setup` lists (type, tenancy, risk, personal data, payments) and commit `harness.yaml`,
`harness.lock` and the agent files.

## Agents in a project

```sh
harness plan --agent backend-api-agent --task "Add a paginated orders endpoint"
harness check
```

Every plan includes all mandatory security directives, whichever agent is selected.

## Hosting on Render

See [deploy-render.md](deploy-render.md): `render.yaml` deploys the single-container image (`docker/render.Dockerfile`)
with a persistent disk and a private PostgreSQL. Try that image locally with
`docker compose --env-file var/compose.env --profile single up --build single`.
