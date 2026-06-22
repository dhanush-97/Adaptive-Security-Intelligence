"""
report_writer.py
────────────────
Saves analysis results to disk as structured JSON.

Output structure:
  reports/
    run_20260415_143022/
      summary.json          ← aggregated stats for the whole batch
      results.json          ← all individual AnalyzeResponse objects
      high_risk.json        ← filtered: risk_score >= 7 only
"""
from __future__ import annotations
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.models.schemas import AnalyzeResponse, BatchAnalyzeResponse, RiskLevel
from app.utils.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


def _serialize(obj) -> str:
    """Custom JSON serializer for Pydantic enums and models."""
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    if hasattr(obj, "value"):  # Enum
        return obj.value
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")


def _build_summary(results: list[AnalyzeResponse], errors: int) -> dict:
    """Aggregate stats across all results."""
    total = len(results)
    if total == 0:
        return {"total": 0, "errors": errors}

    by_risk: dict[str, int] = {level.value: 0 for level in RiskLevel}
    by_attack: dict[str, int] = {}
    llm_calls = 0
    false_positives = 0

    for r in results:
        by_risk[r.risk_level.value] += 1
        key = r.attack_type.value
        by_attack[key] = by_attack.get(key, 0) + 1
        if r.llm_used:
            llm_calls += 1
        if r.is_false_positive:
            false_positives += 1

    avg_score = round(sum(r.risk_score for r in results) / total, 2)
    high_risk_count = by_risk.get("critical", 0) + by_risk.get("high", 0)

    return {
        "total_analyzed":    total,
        "errors_skipped":    errors,
        "average_risk_score":avg_score,
        "high_risk_count":   high_risk_count,
        "false_positives":   false_positives,
        "llm_calls_made":    llm_calls,
        "by_risk_level":     by_risk,
        "by_attack_type":    dict(sorted(by_attack.items(), key=lambda x: -x[1])),
    }


def save_batch_report(
    results: list[AnalyzeResponse],
    errors: int,
    run_id: Optional[str] = None,
) -> Path:
    """
    Write full batch report to OUTPUT_DIR/<run_id>/.
    Returns the run directory path.
    """
    if run_id is None:
        run_id = datetime.now(tz=timezone.utc).strftime("run_%Y%m%d_%H%M%S")

    output_dir = Path(settings.OUTPUT_DIR) / run_id
    output_dir.mkdir(parents=True, exist_ok=True)

    summary = _build_summary(results, errors)

    # ── summary.json ──────────────────────────────────────────────────────
    summary_path = output_dir / "summary.json"
    with open(summary_path, "w") as f:
        json.dump(
            {"run_id": run_id, "generated_at": datetime.now(tz=timezone.utc).isoformat(), **summary},
            f, indent=2, default=_serialize
        )

    # ── results.json ──────────────────────────────────────────────────────
    results_path = output_dir / "results.json"
    with open(results_path, "w") as f:
        json.dump(
            [r.model_dump() for r in results],
            f, indent=2, default=_serialize
        )

    # ── high_risk.json (risk_score >= 7) ──────────────────────────────────
    high_risk = [r for r in results if r.risk_score >= 7]
    high_risk_path = output_dir / "high_risk.json"
    with open(high_risk_path, "w") as f:
        json.dump(
            [r.model_dump() for r in high_risk],
            f, indent=2, default=_serialize
        )

    logger.info(
        f"Report saved to {output_dir}/ "
        f"({len(results)} results, {len(high_risk)} high-risk, {errors} errors)"
    )

    return output_dir
