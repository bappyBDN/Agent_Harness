#!/bin/sh
# Start-up for the single-container image: choose where data lives, run the idempotent setup (migrations, signing
# key, registry restore, first owner, curated content), then serve the API and the admin panel.
#
# Two ways to keep the release signing key across deploys:
#   - UESH_SIGNING_KEY: a secret environment variable (no disk needed; create it with
#     `uesh-admin new-signing-key-for-env --out <file>`). The registry is then rebuilt from the database on start.
#   - a persistent disk mounted at UESH_DATA_DIR (default /var/data); the key file is created there once.
set -eu

DATA="${UESH_DATA_DIR:-/var/data}"
KEY_IN_ENV=""
[ -n "${UESH_SIGNING_KEY:-}" ] && KEY_IN_ENV=1

if [ "$(id -u)" = "0" ]; then
  if [ -z "$KEY_IN_ENV" ] && ! mountpoint -q "$DATA"; then
    echo "UESH: no UESH_SIGNING_KEY and no persistent disk at $DATA." >&2
    echo "UESH: a key created now would be lost on the next deploy and every project would stop trusting releases." >&2
    echo "UESH: set the UESH_SIGNING_KEY secret (uesh-admin new-signing-key-for-env --out FILE) or attach a disk." >&2
    exit 1
  fi
  if ! mountpoint -q "$DATA"; then
    DATA=/tmp/uesh-data  # no disk: work files only; key and releases come from the environment and database
  fi
  mkdir -p "$DATA"
  chown uesh:uesh "$DATA"
  export UESH_DATA_DIR="$DATA"
  # A mounted disk usually belongs to root: hand it to the service user (above), then drop root for good.
  exec setpriv --reuid=uesh --regid=uesh --init-groups -- "$0" "$@"
fi

# Paths must be absolute inside the container; relative values (./var/...) from a .env copy are ignored.
abs_or_default() {
  case "${1:-}" in
    /*) printf '%s' "$1" ;;
    *) printf '%s' "$2" ;;
  esac
}
export UESH_SIGNING_KEY_PATH="$(abs_or_default "${UESH_SIGNING_KEY_PATH:-}" "$DATA/keys/release_signing.pem")"
export UESH_SIGNING_PUBLIC_KEY_PATH="$(abs_or_default "${UESH_SIGNING_PUBLIC_KEY_PATH:-}" "$DATA/keys/release_signing.pub")"
export UESH_REGISTRY_PATH="$(abs_or_default "${UESH_REGISTRY_PATH:-}" "$DATA/policy-registry")"
export UESH_RUN_WORKER_IN_PROCESS="${UESH_RUN_WORKER_IN_PROCESS:-true}"
export HOME=/tmp
# The public address (Render sets RENDER_EXTERNAL_URL) is the allowed browser origin unless one is given.
case "${UESH_CORS_ORIGINS:-}" in
  ""|*localhost*)
    if [ -n "${RENDER_EXTERNAL_URL:-}" ]; then export UESH_CORS_ORIGINS="[\"${RENDER_EXTERNAL_URL}\"]"; fi ;;
esac

if ! touch "$DATA/.write-test" 2>/dev/null; then
  echo "UESH: $DATA is not writable by the service user." >&2
  exit 1
fi
rm -f "$DATA/.write-test"
if [ -z "$KEY_IN_ENV" ]; then
  mkdir -p "$(dirname "$UESH_SIGNING_KEY_PATH")"
  chmod 700 "$(dirname "$UESH_SIGNING_KEY_PATH")"
fi

python -m uesh_api.manage bootstrap "${UESH_SEED_FLAG:---seed}"
# Forwarded headers are trusted because only the host's proxy can reach this port.
exec uvicorn uesh_api.main:app_factory --factory --host 0.0.0.0 --port "${PORT:-10000}" \
  --proxy-headers --forwarded-allow-ips "*" --no-server-header
