"""
conftest.py
───────────
Pytest configuration. Clears the settings cache before each test
so individual tests can override environment values safely.
"""
import pytest
from app.utils.config import get_settings


@pytest.fixture(autouse=True)
def clear_settings_cache():
    """Ensure each test gets a fresh settings object."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()
