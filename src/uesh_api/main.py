from __future__ import annotations

import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import db, errors
from .config import Settings, get_settings
from .routers import auth, governance, knowledge, policy, rules

TELEMETRY_OFF = {"tracing": False, "metrics": False, "logs": False, "operation_spans": False, "auto_configure": False}

API_PREFIX = "/api/v1"
WEB_DIST = Path(__file__).resolve().parents[2] / "apps" / "admin-web" / "dist"


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    problems = settings.check_production_safety()
    if problems:
        raise RuntimeError("Unsafe production configuration: " + "; ".join(problems))
    db.configure(settings.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        worker = None
        if settings.run_worker_in_process and settings.environment != "test":
            from .services.releases import Worker

            worker = Worker(db.session_factory(), settings)
            worker.start()
        yield
        if worker:
            worker.stop_event.set()

    app = FastAPI(title="UESH Admin API", version="0.1.0", lifespan=lifespan,
                  docs_url="/api/docs" if settings.environment != "prod" else None,
                  openapi_url="/api/openapi.json" if settings.environment != "prod" else None, redoc_url=None,
                  # Local data stays local: FastAPI's built-in OpenTelemetry instrumentation is off, and the explicit
                  # auto_configure=False overrides FASTAPI_OTEL_AUTO_CONFIGURE so no host setting can add exporters.
                  telemetry=TELEMETRY_OFF)
    app.state.settings = settings
    errors.install(app)

    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-CSRF-Token", "Idempotency-Key"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        request.state.request_id = "req_" + secrets.token_hex(8)
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if request.url.path.startswith("/api/docs"):
            pass  # swagger UI needs its own CDN assets in dev
        elif request.url.path.startswith("/api"):
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
            response.headers["Cache-Control"] = "no-store"
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
            )
        if settings.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    @app.get("/api/health/live", include_in_schema=False)
    def live():
        return {"status": "ok"}

    @app.get("/api/health/ready", include_in_schema=False)
    def ready():
        from sqlalchemy import text

        try:
            with db.session_factory()() as s:
                s.execute(text("SELECT 1"))
            return {"status": "ready"}
        except Exception:
            return JSONResponse({"status": "unavailable"}, status_code=503)

    for r in (auth.router, rules.router, knowledge.router, policy.router, governance.router):
        app.include_router(r, prefix=API_PREFIX)

    if WEB_DIST.exists():  # single-origin deployment: serve the built admin SPA
        app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            if path.startswith("api/"):
                return JSONResponse({"error": {"code": "NOT_FOUND", "message": "Not found"}}, status_code=404)
            return FileResponse(WEB_DIST / "index.html")

    logging.basicConfig(level=logging.INFO)
    return app


def app_factory() -> FastAPI:  # for `uvicorn --factory uesh_api.main:app_factory`
    return create_app()
