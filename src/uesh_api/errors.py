from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.exc import StaleDataError
from starlette.exceptions import HTTPException as StarletteHTTPException


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Any = None):
        self.status, self.code, self.message, self.details = status, code, message, details
        super().__init__(message)


def not_found(entity: str) -> ApiError:
    return ApiError(404, "NOT_FOUND", f"{entity} not found")


def conflict(code: str, message: str, details: Any = None) -> ApiError:
    return ApiError(409, code, message, details)


def invalid(message: str, details: Any = None, code: str = "VALIDATION_FAILED") -> ApiError:
    return ApiError(422, code, message, details)


def forbidden(message: str = "You do not have permission to perform this action") -> ApiError:
    return ApiError(403, "FORBIDDEN", message)


def _body(request: Request, code: str, message: str, details: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message, "request_id": getattr(request.state, "request_id", "")}
    if details is not None:
        err["details"] = details
    return {"error": err}


def install(app) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError):
        return JSONResponse(_body(request, exc.code, exc.message, exc.details), status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        details = [
            {"loc": ".".join(str(p) for p in e.get("loc", ())), "msg": e.get("msg", "")} for e in exc.errors()
        ]
        return JSONResponse(_body(request, "VALIDATION_FAILED", "Request validation failed", details),
                            status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        code = {401: "UNAUTHENTICATED", 403: "FORBIDDEN", 404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}.get(
            exc.status_code, "HTTP_ERROR")
        return JSONResponse(_body(request, code, str(exc.detail)), status_code=exc.status_code)

    @app.exception_handler(StaleDataError)
    async def _stale(request: Request, exc: StaleDataError):
        # The row's revision changed between read and write: another request won the race (lost-update guard).
        return JSONResponse(_body(request, "VERSION_CONFLICT", "This item was changed by someone else at the same "
                                  "time. Refresh and try again."), status_code=409)

    @app.exception_handler(IntegrityError)
    async def _integrity(request: Request, exc: IntegrityError):
        # A database constraint (unique, foreign key, check) rejected the change; the transaction was rolled back.
        return JSONResponse(_body(request, "CONSTRAINT_VIOLATION", "The change conflicts with existing data and "
                                  "was not saved."), status_code=409)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):  # never leak internals
        import logging

        logging.getLogger("uesh").exception("unhandled error request_id=%s", getattr(request.state, "request_id", ""))
        return JSONResponse(_body(request, "INTERNAL_ERROR", "An internal error occurred"), status_code=500)
