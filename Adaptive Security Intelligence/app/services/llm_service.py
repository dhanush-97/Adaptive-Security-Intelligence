"""
llm_service.py
──────────────
Layer 2 of the hybrid detection pipeline.
Called ONLY when rule_score >= settings.LLM_TRIGGER_SCORE (default: 4).

Why Groq?  Sub-second inference on llama3-70b. Free tier is generous.
           Perfect for Phase 1 — swap to OpenAI/Claude in Phase 2+ with zero
           code changes (just update LLM_PROVIDER env var).

Contract: returns a structured dict that the Analyzer merges into AnalyzeResponse.
"""
from __future__ import annotations
import json
import re
import logging
from typing import Optional

from groq import AsyncGroq

from app.models.schemas import AttackType, WafRule, BackendRemediation
from app.utils.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


# ── Prompt builder ────────────────────────────────────────────────────────────

def _build_prompt(
    url: str,
    method: str,
    payload: Optional[str],
    response_code: int,
    response_body: Optional[str],
    rule_score: int,
    matched_patterns: list[str],
    primary_attack: str,
) -> str:
    """
    Builds the system+user prompt.
    The JSON output schema is specified explicitly so we can parse deterministically.
    """
    patterns_str = ", ".join(matched_patterns) if matched_patterns else "none"

    return f"""You are a senior web application security analyst with expertise in OWASP Top 10, WAF rule writing, and secure code review.

Analyze the following HTTP request/response record and return ONLY a valid JSON object — no markdown, no explanation outside the JSON.

## Input Record
- URL:             {url}
- Method:          {method}
- Payload:         {payload or "(empty)"}
- Response Code:   {response_code}
- Response Body:   {(response_body or "(empty)")[:800]}

## Pre-Analysis (from rule engine)
- Rule Score:      {rule_score}/10
- Matched Rules:   {patterns_str}
- Primary Attack:  {primary_attack}

## Your Task
1. Confirm or override the primary attack classification.
2. Assign a final risk_score (1-10). Be calibrated: 9-10 = active exploit, 7-8 = high confidence attack, 5-6 = suspicious, 3-4 = low/informational, 1-2 = likely clean.
3. Determine if this is a false positive (is_false_positive: true/false).
4. Provide a confidence score (0.0-1.0).
5. Write a clear reasoning string (2-3 sentences max).
6. Generate a vendor-agnostic WAF rule IF risk_score >= 6.
7. Generate backend remediation IF risk_score >= 6 and is_false_positive is false.

## Output JSON Schema (return EXACTLY this structure, no extra keys)
{{
  "attack_type": "<one of: SQL Injection | Cross-Site Scripting (XSS) | Command Injection | Path Traversal | Open Redirect | Server-Side Request Forgery | Insecure Direct Object Reference | Sensitive Data Exposure | Broken Authentication | Security Misconfiguration | No Threat Detected | Unknown>",
  "risk_score": <integer 1-10>,
  "is_false_positive": <true|false>,
  "confidence": <float 0.0-1.0>,
  "reasoning": "<2-3 sentence explanation>",
  "waf_rule": {{
    "target_zone": "<REQUEST_URI | REQUEST_PARAMS | REQUEST_BODY | RESPONSE_BODY | REQUEST_HEADERS>",
    "match_type": "<REGEX | EXACT | CONTAINS>",
    "pattern": "<detection pattern string>",
    "recommended_action": "<BLOCK | LOG | RATE_LIMIT>",
    "example_header": "<optional X-WAF-Rule header value>"
  }} or null,
  "remediation": {{
    "root_cause": "<why this vulnerability exists>",
    "fix_recommendation": "<concrete code fix>",
    "secure_coding_hint": "<Node.js/framework specific hint>",
    "cwe_reference": "<CWE-XXX or null>",
    "owasp_reference": "<OWASP AXX:2021 or null>"
  }} or null
}}"""


# ── Response parser ───────────────────────────────────────────────────────────

def _parse_llm_response(raw: str) -> dict:
    """
    Extract JSON from the LLM response.
    Handles cases where the model wraps output in markdown code fences.
    """
    # Strip ```json ... ``` fences if present
    cleaned = re.sub(r"```(?:json)?\s*", "", raw).strip().rstrip("`").strip()

    # Find first { ... } block
    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if not match:
        raise ValueError(f"No JSON object found in LLM response: {raw[:200]}")

    return json.loads(match.group())


# ── Main call ─────────────────────────────────────────────────────────────────

async def call_llm(
    url: str,
    method: str,
    payload: Optional[str],
    response_code: int,
    response_body: Optional[str],
    rule_score: int,
    matched_patterns: list[str],
    primary_attack: AttackType,
) -> dict:
    """
    Call Groq LLM and return a parsed dict with keys matching AnalyzeResponse fields.
    Raises on API failure — caller should handle and fall back to rule-only result.
    """
    client = AsyncGroq(api_key=settings.GROQ_API_KEY)

    prompt = _build_prompt(
        url, method, payload, response_code, response_body,
        rule_score, matched_patterns, primary_attack.value,
    )

    logger.info(f"Calling Groq ({settings.GROQ_MODEL}) for URL: {url[:80]}")

    chat = await client.chat.completions.create(
        model=settings.GROQ_MODEL,
        messages=[
            {
                "role": "system",
                "content": "You are a web application security analyst. Always respond with valid JSON only.",
            },
            {
                "role": "user",
                "content": prompt,
            },
        ],
        temperature=0.1,      # low temp for consistent structured output
        max_tokens=1024,
    )

    raw_content = chat.choices[0].message.content
    logger.debug(f"Groq raw response: {raw_content[:300]}")

    parsed = _parse_llm_response(raw_content)

    # ── Sanitize and build typed sub-objects ──────────────────────────────────
    waf_data = parsed.get("waf_rule")
    waf_rule = WafRule(**waf_data) if isinstance(waf_data, dict) else None

    rem_data = parsed.get("remediation")
    remediation = BackendRemediation(**rem_data) if isinstance(rem_data, dict) else None

    return {
        "attack_type":       _safe_attack_type(parsed.get("attack_type", "Unknown")),
        "risk_score":        _clamp(int(parsed.get("risk_score", rule_score)), 1, 10),
        "is_false_positive": bool(parsed.get("is_false_positive", False)),
        "confidence":        _clamp(float(parsed.get("confidence", 0.7)), 0.0, 1.0),
        "reasoning":         str(parsed.get("reasoning", "LLM analysis complete.")),
        "waf_rule":          waf_rule,
        "remediation":       remediation,
        "llm_used":          True,
    }


# ── Helpers ───────────────────────────────────────────────────────────────────

def _clamp(val: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, val))


def _safe_attack_type(value: str) -> AttackType:
    """Map LLM string to AttackType enum, falling back to UNKNOWN."""
    for member in AttackType:
        if member.value.lower() == value.lower():
            return member
    return AttackType.UNKNOWN
