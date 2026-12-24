# UESH control plane image (API, publish worker and one-shot setup share it).
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src

# git is required by the publisher (signed releases are committed and tagged in a git registry).
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin uesh

WORKDIR /app
# Exact pinned versions first, so source edits do not reinstall dependencies.
COPY requirements.lock ./
RUN pip install -r requirements.lock

# The source runs from /app/src (PYTHONPATH) rather than being pip-installed, so no unpinned build backend is
# downloaded. `uesh-admin` is a thin wrapper for `python -m uesh_api.manage`.
COPY alembic.ini ./
COPY src ./src
COPY migrations ./migrations
COPY seed ./seed
RUN printf '#!/bin/sh\nexec python -m uesh_api.manage "$@"\n' > /usr/local/bin/uesh-admin \
 && chmod 755 /usr/local/bin/uesh-admin \
 && python -c "import uesh_api.main, uesh_api.manage" \
 && mkdir -p /app/var /app/keys \
 && chown uesh:uesh /app/var /app/keys \
 && chmod 700 /app/keys

USER uesh
VOLUME ["/app/var"]
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health/ready', timeout=4).status == 200 else 1)"]
# Only the web proxy talks to the API, so forwarded headers are trusted from it alone (the API port is not published).
CMD ["uvicorn", "uesh_api.main:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
