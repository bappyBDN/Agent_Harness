# Deploying on Render

The control plane runs as one Docker service: the admin panel, the API and the publish worker, from
`docker/render.Dockerfile`. **No disk is needed.**
- The release signing key is the secret environment variable `UESH_SIGNING_KEY`.
- On every start the policy registry is rebuilt from the database. Ed25519 signatures are deterministic, so each
  rebuilt release is byte-for-byte what was published.

`render.yaml` describes this as a Blueprint, with a Render PostgreSQL. You can also create the service by hand and
use another PostgreSQL such as Neon.

## Service settings

| Setting | Value |
|---|---|
| Language | **Docker** (not Python: the image builds the panel and includes git) |
| Dockerfile Path | `./docker/render.Dockerfile` |
| Docker Build Context | `.` |
| Docker Command / Start Command | leave empty (the image runs `/usr/local/bin/uesh-start`); if required, enter that |
| Health Check Path | `/api/health/ready` |
| Instances | 1 (the publish worker runs inside the service) |

## Environment variables

| Key | Value |
|---|---|
| `UESH_ENVIRONMENT` | `prod` |
| `UESH_DATABASE_URL` | Only the URL: `postgresql://USER:PASSWORD@HOST/DB?sslmode=require`. No `NAME=` in front, no quotes. With Neon, use the direct host (without `-pooler`). |
| `UESH_SIGNING_KEY` | The content of the key file (see below). Secret. |
| `UESH_COOKIE_SECURE` | `true` |
| `UESH_ALLOW_SELF_APPROVAL` | `false` |
| `UESH_RUN_WORKER_IN_PROCESS` | `true` |
| `UESH_APPROVE_CURATED` | `true` (the curated rules are approved and published at install) |
| `UESH_BOOTSTRAP_OWNER_EMAIL` | Your email (first owner; used only while the database has no users) |
| `UESH_BOOTSTRAP_PASSWORD` | A new password of 12+ characters. Delete it from Render after the first sign-in. |
| `UESH_REGISTRY_REMOTE` | Optional: an https git URL with push access (see "Connecting projects"). Leave it out otherwise. |

Do not set `UESH_SIGNING_KEY_PATH`, `UESH_REGISTRY_PATH`, `UESH_CORS_ORIGINS` or `POSTGRES_PASSWORD` on Render.
The start script chooses the paths and allows the service's own URL (`RENDER_EXTERNAL_URL`). Relative paths such
as `./var/...` are ignored.

## Creating the signing key

On your machine, in the repository:

```
.venv/Scripts/python -m uesh_api.manage new-signing-key-for-env --out var/render-signing-key.txt
```

1. Open the file and paste its content (one line) as `UESH_SIGNING_KEY` in Render. The command prints only the
   public key and its fingerprint.
2. Keep a private copy, for example in a password manager, then delete the file. If the key is lost, a new one
   must be pinned by every project.
3. The start script refuses to run if there is neither `UESH_SIGNING_KEY` nor a persistent disk, because a key
   created inside the container would be lost on the next deploy.

## What happens on start

The start script runs these steps in order:
1. Database migrations.
2. Loads the signing key from `UESH_SIGNING_KEY`.
3. Rebuilds the registry from the database.
4. Creates the first owner.
5. Loads and approves the curated rules.
6. Queues a signed release if needed.
7. Starts the server.

The container drops root before any of this. The server runs as uid 10001 with no capabilities. With
`UESH_ENVIRONMENT=prod`, secure cookies, PostgreSQL and the two-person rule are enforced, and `/api/docs` is not
served.

## Connecting projects

Developer machines cannot reach the registry inside the container.
1. Create an empty private git repository for releases.
2. Set `UESH_REGISTRY_REMOTE` to its https URL, with a token that can push. The worker pushes every signed
   release there, and on start the registry is cloned from it.
3. Developers run:
   `harness setup --source https://<git host>/<org>/<registry>.git --trusted-key <public key>`

## Try it locally

`docker compose --env-file var/compose.env --profile single up --build single` runs the same image, with its own
database and a data volume, on http://localhost:8081.

## Limits

- The client address comes from `X-Forwarded-For` as set by Render's proxy. If a client can put its own value in
  front of it, the per-address sign-in limits can be bypassed. The per-account limit and the
  per-email-and-address limit still apply.
- One instance only.
