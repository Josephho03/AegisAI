from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException
from starlette.middleware.cors import CORSMiddleware

from .api import assets, hunt, incidents, lab, overview, records, response, sensor, session, systems, team
from .config import get_settings
from .util import DomainError, new_id

log = logging.getLogger("aegis.api")


def _error(request: Request, status: int, code: str, message: str, details: object = None) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, "details": details,
                                   "request_id": getattr(request.state, "request_id", "")}}, status_code=status)


def create_app() -> FastAPI:
    cfg = get_settings()
    app = FastAPI(title="AegisAI API", version="3.0.0", docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")

    @app.middleware("http")
    async def guard(request: Request, call_next):  # type: ignore[no-untyped-def]
        request.state.request_id = new_id("req")
        if request.method in ("POST", "PATCH", "PUT"):
            # Count real bytes: a chunked body carries no Content-Length to trust.
            size, chunks = 0, []
            async for chunk in request.stream():
                size += len(chunk)
                if size > cfg.max_body_bytes:
                    return _error(request, 413, "too_large", "The request is too large.")
                chunks.append(chunk)
            request._body = b"".join(chunks)
        try:
            result = await call_next(request)
        except Exception as err:
            log.exception("unhandled error %s %s", request.state.request_id, type(err).__name__)
            result = _error(request, 500, "internal", "Something went wrong on the server. Try again, or quote the request id.")
        result.headers["X-Request-ID"] = request.state.request_id
        result.headers["X-Content-Type-Options"] = "nosniff"
        result.headers["Referrer-Policy"] = "no-referrer"
        result.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        result.headers["X-Frame-Options"] = "DENY"
        result.headers.setdefault("Cache-Control", "no-store")
        return result

    app.add_middleware(CORSMiddleware, allow_origins=cfg.allowed_origins.split(","), allow_credentials=True,
                       allow_methods=["GET", "POST", "PATCH"], allow_headers=["Content-Type", "X-CSRF-Token", "Last-Event-ID"])

    @app.exception_handler(DomainError)
    async def domain(request: Request, err: DomainError) -> JSONResponse:
        return _error(request, err.status, err.code, err.message)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, err: RequestValidationError) -> JSONResponse:
        # Report where and why, never echo the submitted value back.
        return _error(request, 422, "invalid_request", "Some fields are missing or invalid.",
                      [{"field": ".".join(map(str, e["loc"][1:])), "problem": e["msg"]} for e in err.errors()])

    @app.exception_handler(HTTPException)
    async def http(request: Request, err: HTTPException) -> JSONResponse:
        return _error(request, err.status_code, "http_error", str(err.detail))

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    for module in (session, overview, assets, incidents, response, lab, records, sensor, systems, hunt, team):
        app.include_router(module.router, prefix="/api/v1")
    return app


app = create_app()
