"""
schemas.py
──────────
Single source of truth for all request/response shapes.
Phase 2 (Node.js) will POST to /analyze using AnalyzeRequest.
Phase 1 CLI batch-processing also populates the same model from CSV rows.
"""
from __future__ import annotations
from typing import Optional
from pydantic import BaseModel, Field, field_validator
from enum import Enum


# ── Enums ─────────────────────────────────────────────────────────────────────

class HttpMethod(str, Enum):
    GET    = "GET"
    POST   = "POST"
    PUT    = "PUT"
    PATCH  = "PATCH"
    DELETE = "DELETE"
    HEAD   = "HEAD"
    OPTIONS = "OPTIONS"


class AttackType(str, Enum):
    SQL_INJECTION      = "SQL Injection"
    XSS                = "Cross-Site Scripting (XSS)"
    COMMAND_INJECTION  = "Command Injection"
    PATH_TRAVERSAL     = "Path Traversal"
    OPEN_REDIRECT      = "Open Redirect"
    SSRF               = "Server-Side Request Forgery"
    IDOR               = "Insecure Direct Object Reference"
    SENSITIVE_DATA     = "Sensitive Data Exposure"
    BROKEN_AUTH        = "Broken Authentication"
    SECURITY_MISC      = "Security Misconfiguration"
    CLEAN              = "No Threat Detected"
    UNKNOWN            = "Unknown"


class RiskLevel(str, Enum):
    CRITICAL = "critical"   # 9-10
    HIGH     = "high"       # 7-8
    MEDIUM   = "medium"     # 5-6
    LOW      = "low"        # 3-4
    INFO     = "info"       # 1-2


# ── Inbound: what comes IN (from CSV or Node.js POST) ─────────────────────────

class AnalyzeRequest(BaseModel):
    """
    Input shape for a single HTTP request/response record.
    CSV columns map directly to these fields.
    Phase 2: Node.js will POST this JSON body to POST /analyze.
    """
    url:           str            = Field(..., description="Full URL of the request")
    method:        HttpMethod     = Field(..., description="HTTP method")
    payload:       Optional[str]  = Field(None, description="Request body or query string payload")
    response_code: int            = Field(..., ge=100, le=599, description="HTTP response status code")
    response_body: Optional[str]  = Field(None, description="Response body (truncated to 2000 chars if large)")

    @field_validator("response_body", "payload", mode="before")
    @classmethod
    def truncate_large_strings(cls, v: Optional[str]) -> Optional[str]:
        """Prevent huge payloads from blowing up the LLM context window."""
        if v and len(v) > 2000:
            return v[:2000] + "...[truncated]"
        return v

    @field_validator("url", mode="before")
    @classmethod
    def strip_url(cls, v: str) -> str:
        return v.strip()


# ── Outbound: what we send BACK ───────────────────────────────────────────────

class WafRule(BaseModel):
    """Vendor-agnostic WAF rule. Phase 2+ will push this to a WAF adapter."""
    target_zone:        str = Field(..., description="Where to apply: REQUEST_URI, REQUEST_PARAMS, BODY, HEADERS")
    match_type:         str = Field(..., description="REGEX | EXACT | CONTAINS")
    pattern:            str = Field(..., description="The detection pattern")
    recommended_action: str = Field(..., description="BLOCK | LOG | RATE_LIMIT")
    example_header:     Optional[str] = Field(None, description="E.g. X-WAF-Rule: block-sqli-001")


class BackendRemediation(BaseModel):
    """Code-level fix guidance for the developer."""
    root_cause:          str = Field(..., description="Why this vulnerability exists")
    fix_recommendation:  str = Field(..., description="How to fix it in code")
    secure_coding_hint:  str = Field(..., description="Language/framework-specific secure pattern")
    cwe_reference:       Optional[str] = Field(None, description="E.g. CWE-89 for SQLi")
    owasp_reference:     Optional[str] = Field(None, description="E.g. OWASP A03:2021")


class AnalyzeResponse(BaseModel):
    """
    Full analysis result per request row.
    Saved as JSON to disk (Phase 1).
    Returned directly from POST /analyze (Phase 2+).
    """
    # ── Identity ──────────────────────────────────────────────────────────────
    url:           str
    method:        str
    response_code: int

    # ── Rule-based layer ──────────────────────────────────────────────────────
    rule_score:       int   = Field(..., ge=0, le=10, description="Score from regex pattern matching (0-10)")
    matched_patterns: list[str] = Field(default_factory=list, description="Which regex rules fired")

    # ── Final classification ──────────────────────────────────────────────────
    is_false_positive: bool
    risk_score:        int        = Field(..., ge=1, le=10)
    risk_level:        RiskLevel
    attack_type:       AttackType
    confidence:        float      = Field(..., ge=0.0, le=1.0)

    # ── LLM layer ─────────────────────────────────────────────────────────────
    reasoning:         str        = Field(..., description="Human-readable explanation from LLM or rule engine")
    llm_used:          bool       = Field(False, description="Whether Groq LLM was called for this row")

    # ── Actionable output ─────────────────────────────────────────────────────
    waf_rule:          Optional[WafRule]           = None
    remediation:       Optional[BackendRemediation] = None

    # ── Metadata ──────────────────────────────────────────────────────────────
    analysis_version:  str = "1.0.0"


class BatchAnalyzeResponse(BaseModel):
    """Wrapper returned by the /analyze/batch endpoint and CLI batch runs."""
    total_rows:      int
    processed:       int
    errors:          int
    results:         list[AnalyzeResponse]
    summary: dict = Field(default_factory=dict, description="Aggregated stats")
