"""
analyze.py  — router
────────────────────
POST /analyze        → single record analysis  (Phase 2 Node.js calls this)
POST /analyze/batch  → array of records        (Phase 2 bulk ingestion)

Both endpoints are ALREADY production-ready for Phase 2.
In Phase 1 they are called by the CLI; in Phase 2 Node.js POSTs here directly.
"""
from __future__ import annotations
import asyncio
import logging
from typing import Annotated

from fastapi import APIRouter, HTTPException, Body, status

from app.models.schemas import (
    AnalyzeRequest, AnalyzeResponse, BatchAnalyzeResponse
)
from app.services.analyzer import analyze_request
from app.services.report_writer import save_batch_report, _build_summary

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/analyze", tags=["Analysis"])


# ── POST /analyze ─────────────────────────────────────────────────────────────

@router.post(
    "",
    response_model=AnalyzeResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze a single HTTP request/response record",
    description=(
        "Accepts a pre-recorded HTTP request/response pair. "
        "Runs rule-based detection, optionally calls Groq LLM, "
        "and returns full classification + WAF rule + remediation."
    ),
)
async def analyze_single(
    body: Annotated[AnalyzeRequest, Body()]
) -> AnalyzeResponse:
    try:
        return await analyze_request(body)
    except Exception as exc:
        logger.exception(f"Unexpected error in /analyze: {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {str(exc)}",
        )


# ── POST /analyze/batch ───────────────────────────────────────────────────────

@router.post(
    "/batch",
    response_model=BatchAnalyzeResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze a batch of HTTP request/response records",
    description=(
        "Accepts up to 500 records. Runs analysis concurrently. "
        "Returns all results plus aggregated summary stats. "
        "Saves a JSON report to disk."
    ),
)
async def analyze_batch(
    body: Annotated[list[AnalyzeRequest], Body()]
) -> BatchAnalyzeResponse:

    if len(body) > 500:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Batch size exceeds maximum of 500 records. Split into smaller batches.",
        )
    if not body:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Batch cannot be empty.",
        )

    results:   list[AnalyzeResponse] = []
    error_count = 0

    # Run all analyses concurrently
    tasks = [analyze_request(req) for req in body]
    raw_results = await asyncio.gather(*tasks, return_exceptions=True)

    for item in raw_results:
        if isinstance(item, Exception):
            logger.warning(f"Batch item failed: {item}")
            error_count += 1
        else:
            results.append(item)

    # Save report to disk
    try:
        save_batch_report(results, error_count)
    except Exception as e:
        logger.warning(f"Failed to save batch report: {e}")

    summary = _build_summary(results, error_count)

    return BatchAnalyzeResponse(
        total_rows=len(body),
        processed=len(results),
        errors=error_count,
        results=results,
        summary=summary,
    )
