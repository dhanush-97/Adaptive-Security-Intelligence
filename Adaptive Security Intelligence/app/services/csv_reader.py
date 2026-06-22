"""
csv_reader.py
─────────────
Reads the Excel/CSV file and yields validated AnalyzeRequest objects.
Handles messy real-world CSV data gracefully:
  - missing optional columns
  - mixed-case method names
  - extra whitespace
  - NaN/null values from pandas
  - malformed rows (logged, skipped, counted in errors)
"""
from __future__ import annotations
import logging
from pathlib import Path
from typing import Generator

import pandas as pd
from pydantic import ValidationError

from app.models.schemas import AnalyzeRequest, HttpMethod

logger = logging.getLogger(__name__)

# Required columns that MUST exist in the CSV
REQUIRED_COLUMNS = {"url", "method", "response_code"}

# Optional columns — filled with sensible defaults if absent
OPTIONAL_COLUMNS = {
    "payload":       None,
    "response_body": None,
}


def _normalize_method(raw: str) -> str:
    """Normalize HTTP method string — handles 'get', ' POST ', etc."""
    return str(raw).strip().upper()


def _safe_str(val) -> str | None:
    """Convert pandas cell to str or None, handling NaN/float."""
    if val is None or (isinstance(val, float)):
        return None
    s = str(val).strip()
    return s if s and s.lower() not in ("nan", "none", "null") else None


def load_csv(path: str | Path) -> Generator[tuple[int, AnalyzeRequest | None, str | None], None, None]:
    """
    Generator that yields (row_number, AnalyzeRequest | None, error_msg | None).

    Usage:
        for row_num, req, error in load_csv("requests.csv"):
            if error:
                print(f"Row {row_num} skipped: {error}")
            else:
                process(req)

    Accepts both .csv and .xlsx files.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"CSV file not found: {path}")

    # ── Load file ──────────────────────────────────────────────────────────
    suffix = path.suffix.lower()
    try:
        if suffix in (".xlsx", ".xls"):
            df = pd.read_excel(path, dtype=str)
        else:
            df = pd.read_csv(path, dtype=str)
    except Exception as e:
        raise ValueError(f"Failed to read file '{path}': {e}")

    # ── Normalize column names: strip whitespace, lowercase ───────────────
    df.columns = [c.strip().lower().replace(" ", "_") for c in df.columns]

    # ── Validate required columns ─────────────────────────────────────────
    missing = REQUIRED_COLUMNS - set(df.columns)
    if missing:
        raise ValueError(
            f"CSV is missing required column(s): {missing}. "
            f"Found columns: {list(df.columns)}"
        )

    # ── Fill optional columns with defaults ───────────────────────────────
    for col, default in OPTIONAL_COLUMNS.items():
        if col not in df.columns:
            logger.warning(f"Optional column '{col}' not found — filling with None")
            df[col] = default

    total = len(df)
    logger.info(f"Loaded {total} rows from '{path}'")

    # ── Yield validated rows ──────────────────────────────────────────────
    for idx, row in df.iterrows():
        row_num = int(idx) + 2  # human-readable (1-indexed + header row)

        url           = _safe_str(row.get("url"))
        method_raw    = _safe_str(row.get("method"))
        response_code = _safe_str(row.get("response_code"))
        payload       = _safe_str(row.get("payload"))
        response_body = _safe_str(row.get("response_body"))

        # Basic presence check before Pydantic
        if not url:
            yield row_num, None, "Empty 'url' field"
            continue
        if not method_raw:
            yield row_num, None, "Empty 'method' field"
            continue
        if not response_code:
            yield row_num, None, "Empty 'response_code' field"
            continue

        # Build request dict for Pydantic validation
        try:
            req = AnalyzeRequest(
                url=url,
                method=_normalize_method(method_raw),
                payload=payload,
                response_code=int(response_code),
                response_body=response_body,
            )
            yield row_num, req, None
        except (ValidationError, ValueError) as e:
            yield row_num, None, str(e)
