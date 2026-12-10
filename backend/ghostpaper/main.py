from __future__ import annotations

import asyncio
import logging
import os

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .api import admin, auth, investigate, public, questions, release
from .config import ConfigError, get_settings, validate_settings
from .db import init_db
from .services.exams import ServiceError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def create_app() -> FastAPI:
    s = get_settings()
    problems = validate_settings(s)
    if problems:
        raise ConfigError("refusing to start - unsafe configuration:\n  - " + "\n  - ".join(problems))
    init_db()
    if s.production:
        from .db import db_session
        from .seed import production_preflight

        with db_session() as db:
            production_preflight(db)
    app = FastAPI(title="Ghost Paper API", version="1.0", docs_url="/api/docs", openapi_url="/api/openapi.json")
    app.add_middleware(
        CORSMiddleware, allow_origins=s.cors_origins, allow_credentials=True,
        allow_methods=["GET", "POST", "PUT"], allow_headers=["Content-Type", "X-CSRF-Token", "X-GP-Client"],
    )
    write_lock = asyncio.Lock()

    @app.middleware("http")
    async def serialise_writes(request: Request, call_next):
        """Mutating requests are serialised so the audit hash chain is strictly
        linear (Postgres deployments additionally use the seq primary key)."""
        if request.method in ("POST", "PUT", "PATCH", "DELETE") or request.url.path in ("/api/auth/session", "/api/audit/verify") or "/package" in request.url.path or "/verify-assignment" in request.url.path or "/evidence/" in request.url.path:
            async with write_lock:
                resp = await call_next(request)
        else:
            resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        if not request.url.path.startswith("/api/docs"):
            resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return resp

    @app.exception_handler(ServiceError)
    async def svc_err(_: Request, e: ServiceError):
        return JSONResponse({"detail": e.msg, "code": e.code}, status_code=e.status)

    for r in (auth, admin, questions, release, investigate, public):
        app.include_router(r.router)

    interval = int(os.environ.get("GP_AUDIT_AUTOCHECKPOINT_S", "120"))
    if interval > 0:
        @app.on_event("startup")
        async def _start_checkpointer():
            asyncio.get_running_loop().create_task(_periodic_checkpoint(interval, write_lock))
    return app


async def _periodic_checkpoint(interval: int, write_lock: asyncio.Lock):
    """Witness the audit head periodically while an unwitnessed tail exists, so the
    truncation window stays bounded even when the system is quiet (P1-3)."""
    from . import audit
    from .db import db_session

    log = logging.getLogger("ghostpaper.audit")
    while True:
        await asyncio.sleep(interval)
        try:
            async with write_lock:
                with db_session() as db:
                    audit.checkpoint(db)
        except Exception as ex:  # never crash the server over a missed checkpoint
            log.warning("periodic audit checkpoint failed: %s", ex)


app = None


def get_app():
    global app
    if app is None:
        app = create_app()
    return app
