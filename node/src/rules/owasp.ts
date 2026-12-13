/** A WAF rule: ordered detectors that flag a request part. */
export type RuleSeverity = "low" | "medium" | "high" | "critical";
export type RuleAction = "block" | "log";

export interface Rule {
  /** Stable id, e.g. "SQLI-UNION". */
  id: string;
  /** Human description. */
  message: string;
  severity: RuleSeverity;
  action: RuleAction;
  /** Regex the (normalized) value is tested against. */
  pattern: RegExp;
  /** Optional "anomaly score" contribution (default by severity). */
  score?: number;
}

export const SEVERITY_SCORE: Record<RuleSeverity, number> = {
  low: 2,
  medium: 5,
  high: 10,
  critical: 20,
};

/**
 * Built-in OWASP-style rule set. Patterns are intentionally conservative to
 * limit false positives; the engine supports anomaly scoring so a single weak
 * hit logs but a cluster blocks. Extend with your own rules.
 */
export const DEFAULT_RULES: Rule[] = [
  // ---- SQL injection ----
  {
    id: "SQLI-UNION",
    message: "SQL UNION SELECT",
    severity: "critical",
    action: "block",
    pattern: /\bunion\b[\s\S]{0,20}\bselect\b/i,
  },
  {
    id: "SQLI-STACKED",
    message: "Stacked SQL query (; DROP/INSERT/UPDATE/DELETE)",
    severity: "critical",
    action: "block",
    pattern: /;\s*(drop|insert|update|delete|alter|truncate)\b/i,
  },
  {
    id: "SQLI-COMMENT",
    message: "SQL comment sequence",
    severity: "medium",
    action: "log",
    pattern: /(\/\*[\s\S]*?\*\/|--\s|\bor\s+1\s*=\s*1\b|'\s*or\s*')/i,
  },
  {
    id: "SQLI-TAUTOLOGY",
    message: "SQL tautology",
    severity: "high",
    action: "block",
    pattern: /'?\s*(or|and)\s+\d+\s*=\s*\d+/i,
  },

  // ---- Cross-site scripting ----
  {
    id: "XSS-SCRIPT",
    message: "<script> tag",
    severity: "critical",
    action: "block",
    pattern: /<\s*script\b/i,
  },
  {
    id: "XSS-EVENT",
    message: "HTML event handler (onerror/onload/onclick)",
    severity: "high",
    action: "block",
    pattern: /\bon(error|load|click|mouseover|focus|submit)\s*=/i,
  },
  {
    id: "XSS-JAVASCRIPT-URI",
    message: "javascript: URI",
    severity: "high",
    action: "block",
    pattern: /\bjavascript\s*:/i,
  },
  {
    id: "XSS-IFRAME",
    message: "iframe/document.write injection",
    severity: "medium",
    action: "log",
    pattern: /(<iframe\b|document\.(cookie|write|location))/i,
  },

  // ---- Path traversal / LFI ----
  {
    id: "TRAVERSAL-DOTDOT",
    message: "Path traversal",
    severity: "critical",
    action: "block",
    pattern: /(\.\.[\/\\]){2,}|(\/etc\/passwd|\/proc\/self\/environ)/i,
  },
  {
    id: "TRAVERSAL-ENCODED",
    message: "Encoded path traversal",
    severity: "high",
    action: "block",
    pattern: /(%2e%2e(%2f|%5c))|(%252e%252e)/i,
  },

  // ---- Remote code execution ----
  {
    id: "RCE-SHELL",
    message: "Shell metacharacter chain",
    severity: "high",
    action: "block",
    pattern: /(\|\s*(sh|bash|nc|curl|wget)\b)|(\$\(.*\))|(`[^`]+`)/i,
  },
  {
    id: "RCE-PHP-WRAPPER",
    message: "PHP stream wrapper (php://, data://)",
    severity: "high",
    action: "block",
    pattern: /\b(php|data|expect|zip|phar):\/\//i,
  },

  // ---- Server-side request forgery ----
  {
    id: "SSRF-INTERNAL",
    message: "SSRF to internal host",
    severity: "high",
    action: "log",
    pattern: /\b(https?:\/\/)?(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|169\.254\.169\.254|\[::1\])/i,
  },

  // ---- Log injection / header injection ----
  {
    id: "CRLF",
    message: "CRLF injection",
    severity: "medium",
    action: "block",
    pattern: /(\r\n|%0d%0a|%0a\r?)/i,
  },
];

export function scoreOf(rule: Rule): number {
  return rule.score ?? SEVERITY_SCORE[rule.severity];
}
