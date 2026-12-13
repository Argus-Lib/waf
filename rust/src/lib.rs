//! Argus WAF — Ruby/Python/Go-equivalent rule set over regex. Mirrors spec/vectors.
use regex::Regex;
use std::sync::OnceLock;

fn score(sev: &str) -> i64 {
    match sev { "low" => 2, "medium" => 5, "high" => 10, "critical" => 20, _ => 0 }
}

struct Rule { id: &'static str, sev: &'static str, pat: Regex }

fn rules() -> &'static Vec<Rule> {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| vec![
        mk("SQLI-UNION", "critical", r"(?i)\bunion\b[\s\S]{0,20}\bselect\b"),
        mk("SQLI-STACKED", "critical", r"(?i);\s*(drop|insert|update|delete|alter|truncate)\b"),
        mk("SQLI-COMMENT", "medium", r"(?i)(/\*[\s\S]*?\*/|--\s|\bor\s+1\s*=\s*1\b|'\s*or\s*')"),
        mk("SQLI-TAUTOLOGY", "high", r"(?i)'?\s*(or|and)\s+\d+\s*=\s*\d+"),
        mk("XSS-SCRIPT", "critical", r"(?i)<\s*script\b"),
        mk("XSS-EVENT", "high", r"(?i)\bon(error|load|click|mouseover|focus|submit)\s*="),
        mk("XSS-JAVASCRIPT-URI", "high", r"(?i)\bjavascript\s*:"),
        mk("XSS-IFRAME", "medium", r"(?i)(<iframe\b|document\.(cookie|write|location))"),
        mk("TRAVERSAL-DOTDOT", "critical", r"(?i)(\.\.[/\\]){2,}|(/etc/passwd|/proc/self/environ)"),
        mk("TRAVERSAL-ENCODED", "high", r"(?i)(%2e%2e(%2f|%5c))|(%252e%252e)"),
        mk("RCE-SHELL", "high", r"(?i)(\|\s*(sh|bash|nc|curl|wget)\b)|(\$\(.*\))|(`[^`]+`)"),
        mk("RCE-PHP-WRAPPER", "high", r"(?i)\b(php|data|expect|zip|phar)://"),
        mk("SSRF-INTERNAL", "high", r"(?i)\b(https?://)?(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|169\.254\.169\.254|\[::1\])"),
        mk("CRLF", "medium", r"(?i)(\r\n|%0d%0a|%0a\r?)"),
    ])
}

fn mk(id: &'static str, sev: &'static str, p: &str) -> Rule {
    Rule { id, sev, pat: Regex::new(p).unwrap() }
}

fn normalize(v: &str) -> String {
    // naive %XX decode (repeat up to 3)
    let mut cur = v.to_string();
    for _ in 0..3 {
        let decoded = percent_decode(&cur);
        if decoded == cur { break; }
        cur = decoded;
    }
    cur.chars().filter(|c| !c.is_control()).collect()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hexval(bytes[i+1]), hexval(bytes[i+2])) {
                out.push(h * 16 + l); i += 3; continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}
fn hexval(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
}

pub struct Waf { pub mode: String, pub threshold: i64 }

pub struct Result { pub blocked: bool, pub score: i64, pub hits: Vec<&'static str> }

impl Waf {
    pub fn new(mode: &str, threshold: i64) -> Self { Self { mode: mode.to_string(), threshold } }

    pub fn inspect(&self, value: &str) -> Result {
        let norm = normalize(value);
        let candidates = [value, norm.as_str()];
        let mut total = 0; let mut hits = Vec::new();
        for r in rules() {
            if candidates.iter().any(|c| r.pat.is_match(c)) {
                total += score(r.sev);
                hits.push(r.id);
            }
        }
        let blocked = self.mode == "enforce" && total >= self.threshold;
        Result { blocked, score: total, hits }
    }
}
