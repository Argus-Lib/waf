// Package arguswaf — OWASP-style request inspection. Mirrors waf/node rules
// and spec/vectors. Zero dependencies.
package arguswaf

import (
	"net/url"
	"regexp"
	"strings"
)

var severityScore = map[string]int{"low": 2, "medium": 5, "high": 10, "critical": 20}

type rule struct {
	id, msg, severity, action string
	pat                       *regexp.Regexp
}

var defaultRules = []rule{
	{"SQLI-UNION", "SQL UNION SELECT", "critical", "block", regexp.MustCompile(`(?i)\bunion\b[\s\S]{0,20}\bselect\b`)},
	{"SQLI-STACKED", "Stacked SQL", "critical", "block", regexp.MustCompile(`(?i);\s*(drop|insert|update|delete|alter|truncate)\b`)},
	{"SQLI-COMMENT", "SQL comment", "medium", "log", regexp.MustCompile(`(?i)(/\*[\s\S]*?\*/|--\s|\bor\s+1\s*=\s*1\b|'\s*or\s*')`)},
	{"SQLI-TAUTOLOGY", "SQL tautology", "high", "block", regexp.MustCompile(`(?i)'?\s*(or|and)\s+\d+\s*=\s*\d+`)},
	{"XSS-SCRIPT", "<script>", "critical", "block", regexp.MustCompile(`(?i)<\s*script\b`)},
	{"XSS-EVENT", "event handler", "high", "block", regexp.MustCompile(`(?i)\bon(error|load|click|mouseover|focus|submit)\s*=`)},
	{"XSS-JAVASCRIPT-URI", "javascript: URI", "high", "block", regexp.MustCompile(`(?i)\bjavascript\s*:`)},
	{"XSS-IFRAME", "iframe/docwrite", "medium", "log", regexp.MustCompile(`(?i)(<iframe\b|document\.(cookie|write|location))`)},
	{"TRAVERSAL-DOTDOT", "Path traversal", "critical", "block", regexp.MustCompile(`(?i)(\.\.[/\\]){2,}|(/etc/passwd|/proc/self/environ)`)},
	{"TRAVERSAL-ENCODED", "Encoded traversal", "high", "block", regexp.MustCompile(`(?i)(%2e%2e(%2f|%5c))|(%252e%252e)`)},
	{"RCE-SHELL", "shell chain", "high", "block", regexp.MustCompile(`(?i)(\|\s*(sh|bash|nc|curl|wget)\b)|(\$\(.*\))|(` + "`[^`]+`" + `)`)},
	{"RCE-PHP-WRAPPER", "PHP wrapper", "high", "block", regexp.MustCompile(`(?i)\b(php|data|expect|zip|phar)://`)},
	{"SSRF-INTERNAL", "SSRF internal", "high", "log", regexp.MustCompile(`(?i)\b(https?://)?(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|169\.254\.169\.254|\[::1\])`)},
	{"CRLF", "CRLF injection", "medium", "block", regexp.MustCompile(`(?i)(\r\n|%0d%0a|%0a\r?)`)},
}

var ctrl = regexp.MustCompile(`[\x00-\x1f\x7f]`)

func normalize(v string) string {
	cur := v
	for i := 0; i < 3; i++ {
		next, err := url.QueryUnescape(cur)
		if err != nil || next == cur {
			break
		}
		cur = next
	}
	return ctrl.ReplaceAllString(cur, "")
}

type Result struct {
	Blocked      bool
	AnomalyScore int
	Hits         []string
}

type Waf struct {
	mode      string
	threshold int
}

func New(mode string, threshold int) *Waf { return &Waf{mode: mode, threshold: threshold} }

func (w *Waf) Inspect(value string) Result {
	score := 0
	var hits []string
	candidates := []string{value, normalize(value)}
	for _, r := range defaultRules {
		for _, c := range candidates {
			if r.pat.MatchString(c) {
				score += severityScore[r.severity]
				hits = append(hits, r.id)
				break
			}
		}
	}
	blocked := w.mode == "enforce" && score >= w.threshold
	if hits == nil {
		hits = []string{}
	}
	return Result{blocked, score, hits}
}

var _ = strings.TrimSpace
