"""Main FastAPI application entrypoint with Windows 11 ProactorEventLoop compatibility."""

import asyncio
import logging
import sys

# CRITICAL FOR WINDOWS 11 + PLAYWRIGHT + UVICORN --RELOAD:
# Must execute before FastAPI/Uvicorn initializes any event loop.
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from app.api.v1 import auth, distribution_lists, help, scans, sites
from app.core.config import get_settings
from app.core.database import SessionLocal, engine, init_db
from app.core.migrations import get_current_schema_version
from app.services.artifact_cleanup import recover_artifact_cleanups
from app.services.scanner_service import cleanup_stale_running_scans
from app.services.scheduler import sentinel_scheduler

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Initialize/migrate database schema, ensure artifact directory exists, and start scheduler."""
    settings = get_settings()
    _ = settings.artifacts_base_path
    init_db()
    db = SessionLocal()
    try:
        try:
            recover_artifact_cleanups(db, settings.artifacts_base_path)
        except Exception:
            logger.exception("Artifact cleanup recovery failed during startup.")
            db.rollback()
    finally:
        db.close()
    db = SessionLocal()
    try:
        cleanup_stale_running_scans(db)
    finally:
        db.close()
    sentinel_scheduler.start()
    try:
        yield
    finally:
        sentinel_scheduler.shutdown()


def create_app() -> FastAPI:
    """Create and configure the OGS Web Integrity Sentinel FastAPI application."""
    settings = get_settings()

    application = FastAPI(
        title=settings.APP_NAME,
        description=(
            "Sistema di monitoraggio anti-defacement e verifica dell'integrità dei siti web "
            "istituzionali e portali di interscambio dati per OGS (Istituto Nazionale di Oceanografia e di Geofisica Sperimentale)."
        ),
        version="3.1.5",
        lifespan=lifespan,
    )

    application.add_middleware(
        SessionMiddleware,
        secret_key=settings.SECRET_KEY,
        session_cookie="ogs_sentinel_session",
        max_age=8 * 3600,
        same_site="lax",
        https_only=settings.ENVIRONMENT == "production",
    )

    @application.middleware("http")
    async def disable_static_asset_cache(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        if request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"
        return response

    application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    api_v1_router = APIRouter(prefix="/api/v1")
    api_v1_router.include_router(auth.router)
    api_v1_router.include_router(distribution_lists.router)
    api_v1_router.include_router(help.router)
    api_v1_router.include_router(sites.router)
    api_v1_router.include_router(scans.router)
    application.include_router(api_v1_router)

    @application.get("/health", tags=["Health"])
    def health_check() -> dict[str, Any]:
        return {
            "status": "healthy",
            "service": settings.APP_NAME,
            "version": application.version,
            "environment": settings.ENVIRONMENT,
            "db_schema_version": get_current_schema_version(engine),
        }

    @application.get("/", response_class=HTMLResponse, include_in_schema=False)
    def serve_spa(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={"app_name": settings.APP_NAME},
        )

    return application


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="127.0.0.1",
        port=8000,
        reload=True,
    )