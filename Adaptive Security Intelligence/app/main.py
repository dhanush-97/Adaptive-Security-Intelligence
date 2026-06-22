"""
main.py
───────
FastAPI application factory.

Phase 1:  CLI calls analyze_request() directly (bypasses HTTP).
          Server also runs for manual testing via Swagger UI.

Phase 2:  Node.js aiWorker.ts POSTs to POST /analyze.
          No code changes needed here — just start the server.
"""
from __future__ import annotations
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routes.analyze import router as analyze_router
from app.routes.health import router as health_router
from app.utils.config import get_settings
from app.utils.logging_config import setup_logging

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown lifecycle."""
    setup_logging()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="Adaptive Security Intelligence — Python AI Service",
        description=(
            "Phase 1: CSV batch analysis + REST endpoint.\n"
            "Phase 2: Node.js POSTs individual events to POST /analyze.\n\n"
            "**Swagger UI** is available at `/docs` for manual testing."
        ),
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # ── CORS (Phase 2: allow Node.js backend origin) ──────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000", "http://localhost:4000"],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    # ── Routes ────────────────────────────────────────────────────────────
    app.include_router(health_router)
    app.include_router(analyze_router)

    return app


app = create_app()


# ── Dev server entrypoint ─────────────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.DEBUG,
        log_level="debug" if settings.DEBUG else "info",
    )
