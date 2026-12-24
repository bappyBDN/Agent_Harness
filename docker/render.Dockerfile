# One-container UESH for hosts that run a single image per service (Render, Fly, Railway...): the admin panel is
# built here and served by the API itself, so the panel and the API share one origin (cookies and CSRF need that).
# The publish worker runs inside the API process. Local multi-container use: docker-compose.yml (default profile).
FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY apps/admin-web/package.json apps/admin-web/package-lock.json ./
# Install scripts are disabled: dependencies are pinned in the lockfile and never run code at install time.
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY apps/admin-web/ ./
RUN npm run build

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src
# git: signed releases are committed and tagged in a git registry. setpriv (util-linux) drops root after start-up.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git util-linux \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin uesh
WORKDIR /app
COPY requirements.lock ./
RUN pip install -r requirements.lock
COPY alembic.ini ./
COPY src ./src
COPY migrations ./migrations
COPY seed ./seed
COPY --from=web /web/dist ./apps/admin-web/dist
COPY docker/render-start.sh /usr/local/bin/uesh-start
RUN printf '#!/bin/sh\nexec python -m uesh_api.manage "$@"\n' > /usr/local/bin/uesh-admin \
 && chmod 755 /usr/local/bin/uesh-admin /usr/local/bin/uesh-start \
 && python -c "import uesh_api.main, uesh_api.manage"
# Starts as root only to give the uesh user the persistent disk; everything else runs as uesh.
EXPOSE 10000
CMD ["/usr/local/bin/uesh-start"]
