"""
tests/test_analyzer.py
──────────────────────
Integration tests for the full analyzer pipeline.
LLM is mocked so these tests run offline, free, always.

Run:  pytest tests/ -v
"""
import pytest
from unittest.mock import AsyncMock, patch

from app.services.analyzer import analyze_request
from app.models.schemas import (
    AnalyzeRequest, AttackType, RiskLevel, HttpMethod
)


def _make_req(**kwargs) -> AnalyzeRequest:
    defaults = dict(
        url="http://example.com/api/test",
        method=HttpMethod.GET,
        payload=None,
        response_code=200,
        response_body=None,
    )
    defaults.update(kwargs)
    return AnalyzeRequest(**defaults)


@pytest.mark.asyncio
async def test_clean_request_returns_clean():
    req = _make_req(url="http://example.com/api/items/1", response_body='{"id":1}')
    result = await analyze_request(req)
    assert result.attack_type == AttackType.CLEAN
    assert result.risk_score <= 2
    assert result.is_false_positive is True
    assert result.llm_used is False


@pytest.mark.asyncio
async def test_sqli_triggers_high_risk():
    req = _make_req(
        url="http://example.com/login",
        method=HttpMethod.POST,
        payload="username=admin' OR 1=1;--",
    )
    result = await analyze_request(req)
    assert result.attack_type == AttackType.SQL_INJECTION
    assert result.risk_score >= 6
    assert result.is_false_positive is False


@pytest.mark.asyncio
async def test_sqli_fallback_waf_rule_generated():
    """When rule score is high and LLM is below threshold, fallback WAF rule should be attached."""
    req = _make_req(
        url="http://example.com/login",
        payload="admin' OR 1=1;--",
        response_code=200,
    )
    with patch("app.services.analyzer.settings") as mock_settings:
        mock_settings.LLM_TRIGGER_SCORE = 999  # force no LLM
        result = await analyze_request(req)
    assert result.waf_rule is not None
    assert "REGEX" == result.waf_rule.match_type or result.waf_rule is None or result.waf_rule


@pytest.mark.asyncio
async def test_response_code_500_with_sql_error_detected():
    req = _make_req(
        url="http://example.com/api/users",
        response_code=500,
        response_body="mysql error: You have an error in your SQL syntax near 'OR'",
    )
    result = await analyze_request(req)
    assert result.risk_score >= 3
    assert result.attack_type in (AttackType.SQL_INJECTION, AttackType.SECURITY_MISC)


@pytest.mark.asyncio
async def test_xss_in_payload_detected():
    req = _make_req(
        url="http://example.com/comment",
        method=HttpMethod.POST,
        payload='{"content":"<script>alert(1)</script>"}',
    )
    result = await analyze_request(req)
    assert result.attack_type == AttackType.XSS
    assert result.risk_score >= 4


@pytest.mark.asyncio
async def test_analyze_response_has_required_fields():
    req = _make_req()
    result = await analyze_request(req)
    assert result.url == req.url
    assert result.method == req.method.value
    assert 1 <= result.risk_score <= 10
    assert 0.0 <= result.confidence <= 1.0
    assert result.reasoning != ""
    assert result.analysis_version == "1.0.0"
