"""
analyzer.py
───────────
The core orchestrator.  Wires together rule_engine → llm_service → AnalyzeResponse.

Score Fusion Formula (same formula you'll use in Phase 2 with SBERT):
  Final Score = rule_score                      (always)
             + llm_adjustment                   (if LLM was called)

  Where llm_adjustment = llm_risk_score - rule_score, clamped to [-2, +3]
  → LLM can nudge the score but can't completely override a strong rule hit.

Risk Level thresholds:
  9-10 → CRITICAL
  7-8  → HIGH
  5-6  → MEDIUM
  3-4  → LOW
  1-2  → INFO
"""
from __future__ import annotations
import logging
from typing import Optional

from app.models.schemas import (
    AnalyzeRequest, AnalyzeResponse, AttackType, RiskLevel,
    WafRule, BackendRemediation
)
from app.services.rule_engine import run_rules
from app.services.llm_service import call_llm
from app.utils.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


# ── Risk level mapping ────────────────────────────────────────────────────────

def _score_to_risk_level(score: int) -> RiskLevel:
    if score >= 9: return RiskLevel.CRITICAL
    if score >= 7: return RiskLevel.HIGH
    if score >= 5: return RiskLevel.MEDIUM
    if score >= 3: return RiskLevel.LOW
    return RiskLevel.INFO


def _score_to_is_fp(score: int, attack_type: AttackType) -> bool:
    """Rule-only false positive heuristic when LLM is not called."""
    return score <= 2 or attack_type == AttackType.CLEAN


# ── Fallback WAF rule (when LLM not called but rule score is high) ─────────────

_FALLBACK_WAF: dict[AttackType, WafRule] = {
    AttackType.SQL_INJECTION: WafRule(
        target_zone="REQUEST_PARAMS",
        match_type="REGEX",
        pattern=r"(?i)(\bor\b\s+1=1|--|'\s*or\s*'1'='1|\bunion\b.{0,30}\bselect\b)",
        recommended_action="BLOCK",
        example_header="X-WAF-Rule: block-sqli-001",
    ),
    AttackType.XSS: WafRule(
        target_zone="REQUEST_PARAMS",
        match_type="REGEX",
        pattern=r"(?i)(<\s*script[\s>]|javascript\s*:|on\w+\s*=\s*['\"]?\s*(alert|eval|fetch))",
        recommended_action="BLOCK",
        example_header="X-WAF-Rule: block-xss-001",
    ),
    AttackType.COMMAND_INJECTION: WafRule(
        target_zone="REQUEST_PARAMS",
        match_type="REGEX",
        pattern=r"(\||;|&&|\$\().{0,20}(cat|ls|id|whoami|bash|sh\b)",
        recommended_action="BLOCK",
        example_header="X-WAF-Rule: block-cmdi-001",
    ),
    AttackType.PATH_TRAVERSAL: WafRule(
        target_zone="REQUEST_URI",
        match_type="REGEX",
        pattern=r"(\.\.[\\/]){2,}|%2e%2e|%252e",
        recommended_action="BLOCK",
        example_header="X-WAF-Rule: block-lfi-001",
    ),
}

_FALLBACK_REMEDIATION: dict[AttackType, BackendRemediation] = {
    AttackType.SQL_INJECTION: BackendRemediation(
        root_cause="User input is concatenated directly into SQL query strings.",
        fix_recommendation="Use parameterized queries / prepared statements. With Prisma: use $queryRaw`SELECT * FROM users WHERE id = ${id}`.",
        secure_coding_hint="Node.js + Prisma: never use string interpolation in SQL. Use `prisma.$queryRaw` or model methods.",
        cwe_reference="CWE-89",
        owasp_reference="OWASP A03:2021",
    ),
    AttackType.XSS: BackendRemediation(
        root_cause="User-controlled data is reflected into HTML responses without escaping.",
        fix_recommendation="Escape all user output. In React: use JSX text nodes (never dangerouslySetInnerHTML). In Express: use a template engine with auto-escaping.",
        secure_coding_hint="Node.js: use the `xss` or `dompurify` npm package for sanitization. Set Content-Security-Policy headers.",
        cwe_reference="CWE-79",
        owasp_reference="OWASP A03:2021",
    ),
    AttackType.COMMAND_INJECTION: BackendRemediation(
        root_cause="User input is passed to shell execution functions without validation.",
        fix_recommendation="Never use exec()/eval() with user input. Use child_process.execFile() with explicit argument arrays, never shell=true.",
        secure_coding_hint="Node.js: use `execFile(cmd, [arg1, arg2])` not `exec(cmd + userInput)`. Validate input against allowlists.",
        cwe_reference="CWE-78",
        owasp_reference="OWASP A03:2021",
    ),
    AttackType.PATH_TRAVERSAL: BackendRemediation(
        root_cause="File paths constructed from user input allow directory escape via ../ sequences.",
        fix_recommendation="Use `path.resolve()` and verify the resolved path starts with your allowed base directory.",
        secure_coding_hint="Node.js: `const safe = path.resolve(BASE_DIR, userInput); if (!safe.startsWith(BASE_DIR)) throw new Error('Path traversal detected');`",
        cwe_reference="CWE-22",
        owasp_reference="OWASP A01:2021",
    ),
}


# ── Core analyzer ─────────────────────────────────────────────────────────────

async def analyze_request(req: AnalyzeRequest) -> AnalyzeResponse:
    """
    Full hybrid analysis pipeline for a single request record.

    Phase 1: rule_engine → [llm if score >= threshold] → AnalyzeResponse
    Phase 2: same function, called from Node.js via POST /analyze
    """

    # ── Step 1: Rule engine ────────────────────────────────────────────────
    rule_result = run_rules(
        url=req.url,
        payload=req.payload,
        response_body=req.response_body,
    )

    rule_score       = rule_result.rule_score
    matched_patterns = rule_result.matched_patterns
    primary_attack   = rule_result.primary_attack
    rule_confidence  = rule_result.confidence

    logger.info(
        f"Rule engine: score={rule_score}, attack={primary_attack.value}, "
        f"patterns={matched_patterns}, url={req.url[:60]}"
    )

    # ── Step 2: Decide whether to call LLM ────────────────────────────────
    use_llm = rule_score >= settings.LLM_TRIGGER_SCORE

    if use_llm:
        try:
            llm_result = await call_llm(
                url=req.url,
                method=req.method.value,
                payload=req.payload,
                response_code=req.response_code,
                response_body=req.response_body,
                rule_score=rule_score,
                matched_patterns=matched_patterns,
                primary_attack=primary_attack,
            )

            # ── Score fusion ──────────────────────────────────────────────
            llm_risk        = llm_result["risk_score"]
            adjustment      = max(-2, min(3, llm_risk - rule_score))
            final_score     = max(1, min(10, rule_score + adjustment))

            return AnalyzeResponse(
                url=req.url,
                method=req.method.value,
                response_code=req.response_code,
                rule_score=rule_score,
                matched_patterns=matched_patterns,
                is_false_positive=llm_result["is_false_positive"],
                risk_score=final_score,
                risk_level=_score_to_risk_level(final_score),
                attack_type=llm_result["attack_type"],
                confidence=llm_result["confidence"],
                reasoning=llm_result["reasoning"],
                llm_used=True,
                waf_rule=llm_result.get("waf_rule"),
                remediation=llm_result.get("remediation"),
            )

        except Exception as exc:
            # LLM failure → graceful degradation to rule-only result
            logger.warning(f"LLM call failed ({exc}), falling back to rule-only analysis")
            use_llm = False

    # ── Step 3: Rule-only result (LLM not needed or failed) ───────────────
    is_fp       = _score_to_is_fp(rule_score, primary_attack)
    # Clamp: minimum 1 always (schema constraint ge=1); cap FP score at 2
    final_score = max(1, rule_score) if not is_fp else max(1, min(rule_score, 2))

    # Attach fallback WAF rule and remediation for high-score rule hits
    waf_rule    = _FALLBACK_WAF.get(primary_attack)    if final_score >= 6 and not is_fp else None
    remediation = _FALLBACK_REMEDIATION.get(primary_attack) if final_score >= 6 and not is_fp else None

    reasoning = (
        f"Rule engine detected {len(matched_patterns)} indicator(s): {', '.join(matched_patterns)}. "
        f"Primary classification: {primary_attack.value}. LLM not triggered (score below threshold)."
        if matched_patterns else
        "No suspicious patterns detected by rule engine. Request appears clean."
    )

    return AnalyzeResponse(
        url=req.url,
        method=req.method.value,
        response_code=req.response_code,
        rule_score=rule_score,
        matched_patterns=matched_patterns,
        is_false_positive=is_fp,
        risk_score=final_score,
        risk_level=_score_to_risk_level(final_score),
        attack_type=primary_attack,
        confidence=rule_confidence,
        reasoning=reasoning,
        llm_used=False,
        waf_rule=waf_rule,
        remediation=remediation,
    )
