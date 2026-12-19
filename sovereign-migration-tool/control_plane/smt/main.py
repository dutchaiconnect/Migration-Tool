"""FastAPI application factory."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import agent_api, web_admin, web_auth, web_jobs
from .config import get_settings
from .db import init_db
from .deps import Forbidden, NeedsLogin, TooManyRequests
from .web import render

log = logging.getLogger("smt")

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    init_db()
    if not s.cookie_secure:
        log.warning("SMT_COOKIE_SECURE is false: only acceptable for local development over http://localhost")
    if s.allow_local_profiles:
        log.warning("SMT_ALLOW_LOCAL_PROFILES is on: demo mode, never use in production")
    yield


def create_app() -> FastAPI:
    app = FastAPI(title="Sovereign Migration Tool", docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        h = resp.headers
        h["Content-Security-Policy"] = CSP
        h["X-Content-Type-Options"] = "nosniff"
        h["Referrer-Policy"] = "no-referrer"
        h["X-Frame-Options"] = "DENY"
        h["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if get_settings().cookie_secure:
            h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        if not request.url.path.startswith("/static/"):
            h["Cache-Control"] = "no-store"
        return resp

    @app.exception_handler(NeedsLogin)
    async def _needs_login(request: Request, exc: NeedsLogin):
        if request.url.path.startswith("/agent/"):
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
        return RedirectResponse("/login?m=expired", status_code=303)

    @app.exception_handler(Forbidden)
    async def _forbidden(request: Request, exc: Forbidden):
        return render(request, "error.html", None, status=403, message=exc.message)

    @app.exception_handler(TooManyRequests)
    async def _too_many(request: Request, exc: TooManyRequests):
        return render(request, "error.html", None, status=429, message="Too many requests. Please wait and retry.")

    @app.exception_handler(404)
    async def _not_found(request: Request, exc):
        if request.url.path.startswith("/agent/"):
            return JSONResponse({"detail": "not found"}, status_code=404)
        return render(request, "error.html", None, status=404, message="Page not found.")

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok"}

    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    app.include_router(web_auth.router)
    app.include_router(web_admin.router)
    app.include_router(web_jobs.router)
    app.include_router(agent_api.router)
    return app


app = create_app()
