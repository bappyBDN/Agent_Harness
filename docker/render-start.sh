#!/bin/sh
# Start-up for the single-container image: prepare the persistent data folder, run the idempotent setup
# (migrations, signing key, first owner, curated content), then serve the API and the admin panel.
set -eu

DATA="${UESH_DATA_DIR:-/var/data}"
export UESH_SIGNING_KEY_PATH="${UESH_SIGNING_KEY_PATH:-$DATA/keys/release_signing.pem}"
export UESH_SIGNING_PUBLIC_KEY_PATH="${UESH_SIGNING_PUBLIC_KEY_PATH:-$DATA/keys/release_signing.pub}"
export UESH_REGISTRY_PATH="${UESH_REGISTRY_PATH:-$DATA/policy-registry}"
export UESH_RUN_WORKER_IN_PROCESS="${UESH_RUN_WORKER_IN_PROCESS:-true}"
export HOME=/tmp
# The public address (Render sets RENDER_EXTERNAL_URL) is the only allowed browser origin.
if [ -z "${UESH_CORS_ORIGINS:-}" ] && [ -n "${RENDER_EXTERNAL_URL:-}" ]; then
  export UESH_CORS_ORIGINS="[\"${RENDER_EXTERNAL_URL}\"]"
fi

if [ "$(id -u)" = "0" ]; then
  # A mounted disk usually belongs to root: hand it to the service user, then drop root for good.
  mkdir -p "$DATA"
  chown uesh:uesh "$DATA"
  exec setpriv --reuid=uesh --regid=uesh --init-groups -- "$0" "$@"
fi

if ! touch "$DATA/.write-test" 2>/dev/null; then
  echo "UESH: $DATA is not writable. Attach a persistent disk there (it holds the signing key and the registry)." >&2
  exit 1
fi
rm -f "$DATA/.write-test"
mkdir -p "$(dirname "$UESH_SIGNING_KEY_PATH")"
chmod 700 "$(dirname "$UESH_SIGNING_KEY_PATH")"

python -m uesh_api.manage bootstrap "${UESH_SEED_FLAG:---seed}"
# Forwarded headers are trusted because only the host's proxy can reach this port.
exec uvicorn uesh_api.main:app_factory --factory --host 0.0.0.0 --port "${PORT:-10000}" \
  --proxy-headers --forwarded-allow-ips "*" --no-server-header
