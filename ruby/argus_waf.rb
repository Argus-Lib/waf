# frozen_string_literal: true
# Argus WAF — Ruby port (zero deps). Mirrors waf/node rules + spec/vectors.
require "uri"

module ArgusWaf
  SCORE = { "low" => 2, "medium" => 5, "high" => 10, "critical" => 20 }.freeze
  RULES = [
    ["SQLI-UNION", "critical", /\bunion\b[\s\S]{0,20}\bselect\b/i],
    ["SQLI-STACKED", "critical", /;\s*(drop|insert|update|delete|alter|truncate)\b/i],
    ["SQLI-COMMENT", "medium", %r{(/\*[\s\S]*?\*/|--\s|\bor\s+1\s*=\s*1\b|'\s*or\s*')}i],
    ["SQLI-TAUTOLOGY", "high", /'?\s*(or|and)\s+\d+\s*=\s*\d+/i],
    ["XSS-SCRIPT", "critical", /<\s*script\b/i],
    ["XSS-EVENT", "high", /\bon(error|load|click|mouseover|focus|submit)\s*=/i],
    ["XSS-JAVASCRIPT-URI", "high", /\bjavascript\s*:/i],
    ["XSS-IFRAME", "medium", /(<iframe\b|document\.(cookie|write|location))/i],
    ["TRAVERSAL-DOTDOT", "critical", %r{(\.\.[/\\]){2,}|(/etc/passwd|/proc/self/environ)}i],
    ["TRAVERSAL-ENCODED", "high", /(%2e%2e(%2f|%5c))|(%252e%252e)/i],
    ["RCE-SHELL", "high", %r{(\|\s*(sh|bash|nc|curl|wget)\b)|(\$\(.*\))|(`[^`]+`)}i],
    ["RCE-PHP-WRAPPER", "high", %r{\b(php|data|expect|zip|phar)://}i],
    ["SSRF-INTERNAL", "high", /\b(https?:\/\/)?(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|169\.254\.169\.254|\[::1\])/i],
    ["CRLF", "medium", /(\r\n|%0d%0a|%0a\r?)/i],
  ].freeze

  class Waf
    def initialize(mode = "enforce", threshold = 20)
      @mode = mode
      @threshold = threshold
    end

    def inspect(value)
      candidates = [value, self.class.normalize(value)]
      score = 0
      hits = []
      RULES.each do |(id, sev, pat)|
        if candidates.any? { |c| c.match?(pat) }
          score += SCORE[sev]
          hits << id
        end
      end
      blocked = @mode == "enforce" && score >= @threshold
      { blocked: blocked, score: score, hits: hits }
    end

    def self.normalize(v)
      cur = v
      3.times do
        nxt = URI.decode_www_form_component(cur) rescue cur
        break if nxt == cur
        cur = nxt
      end
      cur.gsub(/[\x00-\x1f\x7f]/, "")
    end
  end
end
