"""
logging_config.py
─────────────────
Structured, coloured logging for local dev + clean output for production.
Call setup_logging() once at app startup (main.py and cli/main.py).
"""
import logging
import sys
from app.utils.config import get_settings

settings = get_settings()


def setup_logging() -> None:
    level = logging.DEBUG if settings.DEBUG else logging.INFO

    fmt = "[%(asctime)s] %(levelname)-8s %(name)s — %(message)s"
    date_fmt = "%H:%M:%S"

    logging.basicConfig(
        level=level,
        format=fmt,
        datefmt=date_fmt,
        stream=sys.stdout,
        force=True,
    )

    # Quiet noisy third-party loggers
    for noisy in ("httpx", "httpcore", "groq", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
