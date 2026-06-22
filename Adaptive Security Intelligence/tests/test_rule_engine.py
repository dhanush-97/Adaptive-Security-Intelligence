"""
tests/test_rule_engine.py
─────────────────────────
Unit tests for the rule engine.
These run without any API key — pure offline testing.

Run:  pytest tests/ -v
"""
import pytest
from app.services.rule_engine import run_rules
from app.models.schemas import AttackType


class TestSQLInjection:
    def test_auth_bypass_detected(self):
        r = run_rules("http://example.com/login", "admin' OR 1=1;--", None)
        assert r.rule_score >= 4
        assert r.primary_attack == AttackType.SQL_INJECTION

    def test_union_select_detected(self):
        r = run_rules("http://example.com/api?id=1 UNION SELECT * FROM users", None, None)
        assert r.rule_score >= 4
        assert AttackType.SQL_INJECTION == r.primary_attack

    def test_blind_sqli_sleep(self):
        r = run_rules("http://example.com/api", "id=1; sleep(5)--", None)
        assert r.rule_score >= 4

    def test_clean_query_no_match(self):
        r = run_rules("http://example.com/search?q=blue+shoes", None, None)
        assert r.rule_score == 0
        assert r.primary_attack == AttackType.CLEAN


class TestXSS:
    def test_script_tag_in_payload(self):
        r = run_rules("http://example.com/comment", "<script>alert(1)</script>", None)
        assert r.rule_score >= 4
        assert r.primary_attack == AttackType.XSS

    def test_svg_onload_in_url(self):
        r = run_rules("http://example.com/search?q=<svg/onload=alert(1)>", None, None)
        assert r.rule_score >= 4

    def test_xss_reflected_in_response(self):
        r = run_rules("http://example.com/search", None, "<script>alert(document.cookie)</script>")
        assert r.rule_score >= 4
        assert r.primary_attack == AttackType.XSS

    def test_javascript_protocol(self):
        r = run_rules("http://example.com/page", "redirect=javascript:alert(1)", None)
        assert r.rule_score >= 3


class TestCommandInjection:
    def test_pipe_whoami(self):
        r = run_rules("http://example.com/ping?host=127.0.0.1|whoami", None, None)
        assert r.rule_score >= 4
        assert r.primary_attack == AttackType.COMMAND_INJECTION

    def test_cat_passwd(self):
        r = run_rules("http://example.com/exec", "cmd=;cat /etc/passwd", None)
        assert r.rule_score >= 4


class TestPathTraversal:
    def test_dotdot_slash(self):
        r = run_rules("http://example.com/files?path=../../etc/passwd", None, None)
        assert r.rule_score >= 4
        assert r.primary_attack == AttackType.PATH_TRAVERSAL

    def test_url_encoded_traversal(self):
        r = run_rules("http://example.com/files?path=%2e%2e%2f%2e%2e%2fetc%2fpasswd", None, None)
        assert r.rule_score >= 4


class TestSensitiveDataExposure:
    def test_password_in_response(self):
        r = run_rules("http://example.com/api/users", None, '{"id":1,"password":"secret123"}')
        assert r.rule_score >= 3
        assert r.primary_attack == AttackType.SENSITIVE_DATA

    def test_api_key_in_response(self):
        r = run_rules("http://example.com/debug", None, 'api_key: "sk-abcdefghij1234567890"')
        assert r.rule_score >= 3

    def test_jwt_in_response(self):
        token = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VySWQiOjF9.signature_here_abc123"
        r = run_rules("http://example.com/api", None, f'{{"token":"{token}"}}')
        assert r.rule_score >= 3


class TestSSRF:
    def test_localhost_ssrf(self):
        r = run_rules("http://example.com/fetch?url=http://127.0.0.1:8080/admin", None, None)
        assert r.rule_score >= 4
        assert r.primary_attack == AttackType.SSRF

    def test_cloud_metadata_ssrf(self):
        r = run_rules("http://example.com/fetch?url=http://169.254.169.254/latest/meta-data/", None, None)
        assert r.rule_score >= 4


class TestScoring:
    def test_score_capped_at_10(self):
        # Many rules firing should not exceed 10
        r = run_rules(
            "http://example.com/login?id=1' UNION SELECT * FROM users;--&redirect=javascript:alert(1)",
            "<script>alert(1)</script>; cat /etc/passwd",
            "<script>document.write(document.cookie)</script>",
        )
        assert r.rule_score <= 10

    def test_multiple_patterns_increases_confidence(self):
        r_single = run_rules("http://example.com/login", "' OR 1=1", None)
        r_multi  = run_rules("http://example.com/login", "' OR 1=1 UNION SELECT -- sleep(5)", None)
        assert r_multi.confidence >= r_single.confidence

    def test_clean_request_confidence_zero(self):
        r = run_rules("http://example.com/api/items/1", None, '{"id":1,"name":"chair"}')
        assert r.rule_score == 0
        assert r.confidence == 0.0
