"""Argus WAF — Python port (zero deps). Mirrors waf/node rules + spec/vectors."""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import unquote

SEVERITY_SCORE = {"low": 2, "medium": 5, "high": 10, "critical": 20}

# (id, message, severity, action, pattern)
DEFAULT_RULES = [
    ("SQLI-UNION", "SQL UNION SELECT", "critical", "block", re.compile(r"\bunion\b[\s\S]{0,20}\bselect\b", re.I)),
    ("SQLI-STACKED", "Stacked SQL query", "critical", "block", re.compile(r";\s*(drop|insert|update|delete|alter|truncate)\b", re.I)),
    ("SQLI-COMMENT", "SQL comment sequence", "medium", "log", re.compile(r"(/\*[\s\S]*?\*/|--\s|\bor\s+1\s*=\s*1\b|'\s*or\s*')", re.I)),
    ("SQLI-TAUTOLOGY", "SQL tautology", "high", "block", re.compile(r"'?\s*(or|and)\s+\d+\s*=\s*\d+", re.I)),
    ("XSS-SCRIPT", "<script> tag", "critical", "block", re.compile(r"<\s*script\b", re.I)),
    ("XSS-EVENT", "HTML event handler", "high", "block", re.compile(r"\bon(error|load|click|mouseover|focus|submit)\s*=", re.I)),
    ("XSS-JAVASCRIPT-URI", "javascript: URI", "high", "block", re.compile(r"\bjavascript\s*:", re.I)),
    ("XSS-IFRAME", "iframe/document.write", "medium", "log", re.compile(r"(<iframe\b|document\.(cookie|write|location))", re.I)),
    ("TRAVERSAL-DOTDOT", "Path traversal", "critical", "block", re.compile(r"(\.\.[/\\]){2,}|(/etc/passwd|/proc/self/environ)", re.I)),
    ("TRAVERSAL-ENCODED", "Encoded path traversal", "high", "block", re.compile(r"(%2e%2e(%2f|%5c))|(%252e%252e)", re.I)),
    ("RCE-SHELL", "Shell metacharacter chain", "high", "block", re.compile(r"(\|\s*(sh|bash|nc|curl|wget)\b)|(\$\(.*\))|(`[^`]+`)", re.I)),
    ("RCE-PHP-WRAPPER", "PHP stream wrapper", "high", "block", re.compile(r"\b(php|data|expect|zip|phar)://", re.I)),
    ("SSRF-INTERNAL", "SSRF to internal host", "high", "log", re.compile(r"\b(https?://)?(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|169\.254\.169\.254|\[::1\])", re.I)),
    ("CRLF", "CRLF injection", "medium", "block", re.compile(r"(\r\n|%0d%0a|%0a\r?)", re.I)),
]

CTRL = re.compile(r"[\x00-\x1f\x7f]")


def normalize(value: str) -> str:
    cur = value
    for _ in range(3):
        try:
            nxt = unquote(cur.replace("+", " "))
        except Exception:
            break
        if nxt == cur:
            break
        cur = nxt
    return CTRL.sub("", cur)


@dataclass
class WafResult:
    blocked: bool
    anomaly_score: int
    hits: list = field(default_factory=list)  # list[rule_id]


class Waf:
    def __init__(self, mode="enforce", block_threshold=20, rules=None):
        self.mode = mode
        self.block_threshold = block_threshold
        self.rules = rules if rules is not None else DEFAULT_RULES

    def inspect(self, value: str) -> WafResult:
        hits = []
        score = 0
        candidates = {value, normalize(value)}
        for (rid, _msg, sev, _action, pat) in self.rules:
            for cand in candidates:
                if pat.search(cand):
                    score += SEVERITY_SCORE[sev]
                    hits.append(rid)
                    break
        blocked = self.mode == "enforce" and score >= self.block_threshold
        return WafResult(blocked, score, hits)
