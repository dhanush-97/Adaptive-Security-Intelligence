"""
config.py
─────────
Centralised settings using pydantic-settings.
All configuration comes from environment variables or .env file.
Never hardcode secrets — always use this module.
"""
from __future__ import annotations
from functools import lru_cache
from typing import Any

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Groq ──────────────────────────────────────────────────────────────
    GROQ_API_KEY: str = "not-set"
    GROQ_MODEL:   str = "llama3-70b-8192"

    # ── Server ────────────────────────────────────────────────────────────
    HOST:  str = "0.0.0.0"
    PORT:  int = 8000
    DEBUG: bool = False

    # ── Analysis ──────────────────────────────────────────────────────────
    # Rule score at or above this → LLM is called
    LLM_TRIGGER_SCORE: int = 4
    # Where to write JSON reports
    OUTPUT_DIR: str = "./reports"

    @field_validator("DEBUG", mode="before")
    @classmethod
    def parse_debug_mode(cls, value: Any) -> Any:
        if isinstance(value, str):
            normalized = value.strip().lower()
            if normalized in {"release", "prod", "production"}:
                return False
            if normalized in {"debug", "dev", "development"}:
                return True
        return value


@lru_cache
def get_settings() -> Settings:
    """
    Cached singleton — call get_settings() anywhere without re-reading .env.
    Cache is cleared automatically in tests via dependency override.
    """
    return Settings()
