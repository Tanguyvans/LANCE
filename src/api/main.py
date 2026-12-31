"""NATO Smart City IoT — FastAPI application entry point."""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from src.api.auth import (
    _auth_all_required,
    _launch_auth_required,
    is_request_authenticated,
    require_admin_auth,
    require_mutation_auth,
)
from src.benchmark.metric_contract import LANCE_VERSION
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from dotenv import load_dotenv
from starlette.middleware.gzip import GZipMiddleware

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")

from src.api.routes import (
    activity,
    admin_session,
    comparisons,
    models,
    pipeline,
    procedures,
    providers,
    runs,
    scenario_generator,
    scenarios,
    topology,
)
from src.db import database as _db

_db.recover_interrupted_queue_runs()

STATIC_DIR = ROOT / "src" / "static"

app = FastAPI(
    title="NATO Smart City IoT — Pentest Orchestrator",
    version=LANCE_VERSION,
    docs_url="/api/docs",
    dependencies=[Depends(require_mutation_auth)],
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=1000)

def _require_lab_mode() -> None:
    """Reject laboratory/benchmark management routes when LANCE_MODE=audit."""
    if pipeline._is_audit_mode():
        raise HTTPException(
            status_code=403,
            detail="Audit mode only: laboratory scenario and comparison endpoints are disabled.",
        )


# API routers
app.include_router(activity.router, prefix="/api/activity", tags=["activity"])
app.include_router(admin_session.router, prefix="/api/admin/session", tags=["admin"])
app.include_router(topology.router,  prefix="/api/topology",  tags=["topology"])
app.include_router(runs.router,      prefix="/api/runs",      tags=["runs"])
app.include_router(pipeline.router,  prefix="/api/pipeline",  tags=["pipeline"])
app.include_router(procedures.router, prefix="/api/procedures", tags=["procedures"])
app.include_router(
    comparisons.router,
    prefix="/api/comparisons",
    tags=["comparisons"],
    dependencies=[Depends(_require_lab_mode)],
)
app.include_router(
    scenarios.router,
    prefix="/api/scenarios",
    tags=["scenarios"],
    dependencies=[Depends(_require_lab_mode)],
)
app.include_router(
    scenario_generator.router,
    prefix="/api/scenario-generator",
    tags=["scenario-generator"],
    dependencies=[Depends(_require_lab_mode)],
)
app.include_router(models.router,    prefix="/api/models",    tags=["models"])
app.include_router(providers.router, prefix="/api/providers", tags=["providers"])

# Serve static files (JS, CSS) — no-cache pour forcer le rechargement
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.middleware("http")
async def auth_all_docs_guard(request: Request, call_next) -> Response:
    """Enforce LANCE_REQUIRE_AUTH_ALL=1 on FastAPI built-in docs (/api/docs, /openapi.json, /redoc)."""
    if _auth_all_required() and request.url.path in {"/api/docs", "/openapi.json", "/redoc"}:
        try:
            require_admin_auth(request)
        except HTTPException as exc:
            from fastapi.responses import JSONResponse

            return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
    return await call_next(request)


@app.middleware("http")
async def cache_control(request: Request, call_next) -> Response:
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/static/") or path in ("/", "/v2"):
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response


@app.get("/", include_in_schema=False)
def index():
    """Serve the canonical dashboard."""
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/v2", include_in_schema=False)
def redirect_legacy_dashboard():
    """Keep old monitor bookmarks pointing to the canonical dashboard."""
    return RedirectResponse(url="/", status_code=308)


def get_app_mode() -> str:
    """Return the active application mode: ``audit`` (network-only) or ``lab`` (default)."""
    raw = (os.environ.get("LANCE_MODE") or "lab").strip().lower()
    return "audit" if raw == "audit" else "lab"


@app.get("/api/environment")
def environment(request: Request = None):
    """Deployment identity, active UI/API mode, optional admin scope ceilings, and lab lock."""
    from src.agent.network_scope import env_allowed_cidr, env_excluded_ips

    mode = get_app_mode()
    auth_all = _auth_all_required()
    roe_required = (os.environ.get("LANCE_REQUIRE_SIGNED_ROE", "") or "").strip().lower() in {
        "1", "true", "yes", "on",
    }
    if auth_all and (request is None or not is_request_authenticated(request)):
        return {
            "mode": mode,
            "launch_auth_required": True,
            "auth_all_required": True,
            "roe_required": roe_required,
        }
    try:
        allowed_net = env_allowed_cidr()
        allowed_cidr = str(allowed_net) if allowed_net is not None else None
    except ValueError:
        allowed_cidr = None
    try:
        excluded_ips = env_excluded_ips()
    except ValueError:
        excluded_ips = []
    camel_default = (os.environ.get("LANCE_CAMEL_ISOLATION", "") or "").strip().lower() in {
        "1", "true", "yes", "on",
    }
    camel_model = (os.environ.get("LANCE_CAMEL_MODEL", "") or "").strip() or None
    return {
        "instance": os.environ.get("LANCE_INSTANCE", "standalone"),
        "branch": os.environ.get("LANCE_BRANCH"),
        "commit": os.environ.get("LANCE_COMMIT"),
        "lab_lock_enabled": bool(os.environ.get("LANCE_LAB_LOCK")),
        "mode": mode,
        "allowed_cidr": allowed_cidr,
        "excluded_ips": excluded_ips,
        "launch_auth_required": _launch_auth_required(),
        "auth_all_required": auth_all,
        "roe_required": roe_required,
        "camel_isolation_default": camel_default,
        "camel_model": camel_model,
    }
