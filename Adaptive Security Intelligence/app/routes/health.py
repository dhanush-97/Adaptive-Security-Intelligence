"""
health.py
─────────
GET /health  →  readiness check
Used by Docker, load balancers, and Phase 2 Node.js startup checks.
"""
from fastapi import APIRouter
from app.utils.config import get_settings

router = APIRouter(tags=["Health"])
settings = get_settings()


@router.get("/health", summary="Health check")
async def health() -> dict:
    return {
        "status":  "ok",
        "version": "1.0.0",
        "phase":   1,
        "model":   settings.GROQ_MODEL,
        "llm_trigger_score": settings.LLM_TRIGGER_SCORE,
    }
