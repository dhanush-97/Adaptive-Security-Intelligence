"""
rule_engine.py
──────────────
Layer 1 of the hybrid detection pipeline.
Pure Python regex — zero API calls, zero latency, always runs first.

Design principle:
  - Each rule has a name, pattern, attack_type, and score weight.
  - Multiple rules can fire for one request → scores are ADDITIVE, capped at 10.
  - Result feeds into the score fusion formula:
      Final Score = rule_score + (llm_adjustment if llm_used else 0)
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import Optional
from app.models.schemas import AttackType


# ── Rule definition ───────────────────────────────────────────────────────────

@dataclass
class Rule:
    name:        str
    pattern:     str          # raw regex string
    attack_type: AttackType
    score:       int          # contribution to rule_score (1-4 per rule)
    targets:     list[str]    # which fields to check: "url", "payload", "response_body"
    compiled:    re.Pattern   = field(init=False, repr=False)

    def __post_init__(self):
        self.compiled = re.compile(self.pattern, re.IGNORECASE | re.DOTALL)


# ── Rule registry ─────────────────────────────────────────────────────────────
# Score guide:
#   4 → near-certain attack indicator
#   3 → strong indicator
#   2 → moderate / common in attacks
#   1 → weak / seen in legit traffic too

RULES: list[Rule] = [

    # ── SQL Injection ──────────────────────────────────────────────────────────
    Rule("sqli_auth_bypass",
         r"('\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+|'\s*(or|and)\s+\d+=\d+|'\s*--|\bor\s+1\s*=\s*1\b)",
         AttackType.SQL_INJECTION, 4, ["url", "payload"]),

    Rule("sqli_union_select",
         r"\bunion\b.{0,30}\bselect\b",
         AttackType.SQL_INJECTION, 4, ["url", "payload"]),

    Rule("sqli_comment_probe",
         r"(--|#|/\*|\*/|;--)",
         AttackType.SQL_INJECTION, 2, ["url", "payload"]),

    Rule("sqli_stacked_queries",
         r";\s*(select|insert|update|delete|drop|create|alter)\b",
         AttackType.SQL_INJECTION, 4, ["url", "payload"]),

    Rule("sqli_blind_time",
         r"\b(sleep|benchmark|waitfor\s+delay|pg_sleep)\s*\(",
         AttackType.SQL_INJECTION, 4, ["url", "payload"]),

    Rule("sqli_error_based",
         r"\b(extractvalue|updatexml|floor\(rand|exp\(~)",
         AttackType.SQL_INJECTION, 3, ["url", "payload"]),

    # ── XSS ───────────────────────────────────────────────────────────────────
    Rule("xss_script_tag",
         r"<\s*script[\s>]",
         AttackType.XSS, 4, ["url", "payload", "response_body"]),

    Rule("xss_event_handler",
         r"\bon\w+\s*=\s*['\"]?\s*(alert|confirm|prompt|eval|fetch|xmlhttprequest)",
         AttackType.XSS, 4, ["url", "payload", "response_body"]),

    Rule("xss_javascript_proto",
         r"javascript\s*:",
         AttackType.XSS, 3, ["url", "payload", "response_body"]),

    Rule("xss_svg_payload",
         r"<\s*svg[^>]*\bon\w+\s*=",
         AttackType.XSS, 4, ["url", "payload", "response_body"]),

    Rule("xss_dom_sink",
         r"(document\.write|innerHTML\s*=|eval\s*\(|setTimeout\s*\(|setInterval\s*\()",
         AttackType.XSS, 3, ["payload", "response_body"]),

    Rule("xss_reflected_in_response",
         r"<\s*script[^>]*>.*?(alert|confirm|prompt)\s*\(",
         AttackType.XSS, 4, ["response_body"]),

    # ── Command Injection ──────────────────────────────────────────────────────
    Rule("cmdi_pipe_commands",
         r"(\||;|&&|\$\(|`).{0,20}(cat|ls|id|whoami|uname|ifconfig|wget|curl|bash|sh|python)",
         AttackType.COMMAND_INJECTION, 4, ["url", "payload"]),

    Rule("cmdi_path_exec",
         r"(/etc/passwd|/etc/shadow|/bin/sh|/bin/bash|cmd\.exe|powershell)",
         AttackType.COMMAND_INJECTION, 4, ["url", "payload"]),

    Rule("cmdi_backtick",
         r"`[^`]{1,100}`",
         AttackType.COMMAND_INJECTION, 3, ["url", "payload"]),

    # ── Path Traversal ────────────────────────────────────────────────────────
    Rule("path_traversal_dotdot",
         r"(\.\.[\\/]){2,}",
         AttackType.PATH_TRAVERSAL, 4, ["url", "payload"]),

    Rule("path_traversal_encoded",
         r"(%2e%2e|%252e%252e|\.\.%2f|%2f\.\.)",
         AttackType.PATH_TRAVERSAL, 4, ["url"]),

    Rule("path_traversal_sensitive",
         r"(/etc/passwd|/etc/hosts|/windows/system32|web\.config|\.htaccess|\.env)",
         AttackType.PATH_TRAVERSAL, 4, ["url", "payload"]),

    # ── Open Redirect ─────────────────────────────────────────────────────────
    Rule("open_redirect_param",
         r"[?&](redirect|return|url|next|dest|goto|target|redir|redirect_uri|callback)\s*=\s*https?://",
         AttackType.OPEN_REDIRECT, 3, ["url"]),

    Rule("open_redirect_response",
         r"location:\s*https?://[^/\s]",
         AttackType.OPEN_REDIRECT, 2, ["response_body"]),

    # ── SSRF ──────────────────────────────────────────────────────────────────
    Rule("ssrf_internal_ip",
         r"[?&=](https?://)?(127\.0\.0\.1|0\.0\.0\.0|localhost|169\.254\.169\.254|::1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)",
         AttackType.SSRF, 4, ["url", "payload"]),

    Rule("ssrf_cloud_metadata",
         r"169\.254\.169\.254|metadata\.google\.internal|instance-data",
         AttackType.SSRF, 4, ["url", "payload"]),

    # ── Sensitive Data Exposure ───────────────────────────────────────────────
    Rule("sensitive_data_jwt",
         r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
         AttackType.SENSITIVE_DATA, 3, ["response_body"]),

    Rule("sensitive_data_api_key",
         r"(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{16,}",
         AttackType.SENSITIVE_DATA, 3, ["response_body"]),

    Rule("sensitive_data_password_field",
         r'"password"\s*:\s*"[^"]{4,}"',
         AttackType.SENSITIVE_DATA, 3, ["response_body"]),

    Rule("sensitive_data_stack_trace",
         r"(stack trace|traceback|at\s+\w+\.\w+\(.*?:\d+\)|exception in thread|unhandled exception)",
         AttackType.SENSITIVE_DATA, 2, ["response_body"]),

    # ── Security Misconfiguration ─────────────────────────────────────────────
    Rule("secmisc_error_verbose",
         r"(sql syntax|mysql error|ora-\d+|syntax error near|unclosed quotation|pg_query\(\))",
         AttackType.SECURITY_MISC, 3, ["response_body"]),

    Rule("secmisc_debug_endpoint",
         r"/(debug|test|admin|actuator|swagger|graphiql|__debug__|phpinfo|server-status)",
         AttackType.SECURITY_MISC, 2, ["url"]),

    Rule("secmisc_directory_listing",
         r"(index of /|parent directory|directory listing for)",
         AttackType.SECURITY_MISC, 3, ["response_body"]),
]


# ── Engine ────────────────────────────────────────────────────────────────────

@dataclass
class RuleResult:
    rule_score:       int
    matched_patterns: list[str]
    primary_attack:   AttackType
    confidence:       float        # 0.0–1.0 from rule layer alone


def run_rules(url: str, payload: Optional[str], response_body: Optional[str]) -> RuleResult:
    """
    Run all rules against the three text fields.
    Returns aggregated score, matched rule names, and primary attack type.
    """
    fields = {
        "url":           url or "",
        "payload":       payload or "",
        "response_body": response_body or "",
    }

    total_score    = 0
    matched_names: list[str] = []
    attack_counts: dict[AttackType, int] = {}

    for rule in RULES:
        for target in rule.targets:
            text = fields.get(target, "")
            if text and rule.compiled.search(text):
                total_score += rule.score
                if rule.name not in matched_names:
                    matched_names.append(rule.name)
                attack_counts[rule.attack_type] = attack_counts.get(rule.attack_type, 0) + rule.score
                break  # each rule fires once per request, regardless of how many fields match

    # Cap at 10
    capped_score = min(total_score, 10)

    # Primary attack = highest-scoring category
    if attack_counts:
        primary = max(attack_counts, key=lambda k: attack_counts[k])
    else:
        primary = AttackType.CLEAN

    # Simple confidence heuristic from rule layer:
    # 0 matches → 0.0, 1 match → 0.5, 2+ matches → scales toward 0.9
    n = len(matched_names)
    rule_confidence = round(min(0.5 + (n - 1) * 0.15, 0.90), 2) if n > 0 else 0.0

    return RuleResult(
        rule_score=capped_score,
        matched_patterns=matched_names,
        primary_attack=primary,
        confidence=rule_confidence,
    )
