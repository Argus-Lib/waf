package io.argus.waf;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Argus WAF (Java) — OWASP-style inspection. Skeleton: mirrors waf/node rules. */
public final class Waf {
    private record Rule(String id, int sev, Pattern pat) {}

    private static final Map<String, Integer> SCORE =
            Map.of("low", 2, "medium", 5, "high", 10, "critical", 20);

    private static final List<Rule> RULES = List.of(
            r("SQLI-UNION", "critical", "\\bunion\\b[\\s\\S]{0,20}\\bselect\\b"),
            r("SQLI-STACKED", "critical", ";\\s*(drop|insert|update|delete|alter|truncate)\\b"),
            r("XSS-SCRIPT", "critical", "<\\s*script\\b"),
            r("XSS-EVENT", "high", "\\bon(error|load|click|mouseover|focus|submit)\\s*="),
            r("TRAVERSAL-DOTDOT", "critical", "(\\.\\.[/\\\\]){2,}|(/etc/passwd|/proc/self/environ)"),
            r("CRLF", "medium", "(\\r\\n|%0d%0a|%0a\\r?)")
    );

    private final String mode;
    private final int threshold;

    public Waf(String mode, int threshold) { this.mode = mode; this.threshold = threshold; }

    public record Result(boolean blocked, int score, List<String> hits) {}

    public Result inspect(String value) {
        int total = 0;
        List<String> hits = new ArrayList<>();
        for (Rule rule : RULES) {
            if (rule.pat().matcher(value).find()) { total += SCORE.get(rule.sev()); hits.add(rule.id()); }
        }
        return new Result("enforce".equals(mode) && total >= threshold, total, hits);
    }

    private static Rule r(String id, String sev, String regex) {
        return new Rule(id, SCORE.get(sev), Pattern.compile(regex, Pattern.CASE_INSENSITIVE));
    }
}
