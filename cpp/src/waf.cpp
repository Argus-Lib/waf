#include "waf.hpp"
#include <array>
#include <regex>
#include <cctype>
namespace argus {
namespace {
struct Rule { const char* id; int sev; std::regex pat; };
const std::array<Rule, 14>& rules() {
    static const std::array<Rule, 14> R = {{
        {"SQLI-UNION", 20, std::regex(R"(\bunion\b[\s\S]{0,20}\bselect\b)", std::regex::icase)},
        {"SQLI-STACKED", 20, std::regex(R"(;\s*(drop|insert|update|delete|alter|truncate)\b)", std::regex::icase)},
        {"SQLI-COMMENT", 5, std::regex(R"((/\*[\s\S]*?\*/|--\s|\bor\s+1\s*=\s*1\b|'\s*or\s*'))", std::regex::icase)},
        {"SQLI-TAUTOLOGY", 10, std::regex(R"('?\s*(or|and)\s+\d+\s*=\s*\d+)", std::regex::icase)},
        {"XSS-SCRIPT", 20, std::regex(R"(<\s*script\b)", std::regex::icase)},
        {"XSS-EVENT", 10, std::regex(R"(\bon(error|load|click|mouseover|focus|submit)\s*=)", std::regex::icase)},
        {"XSS-JAVASCRIPT-URI", 10, std::regex(R"(\bjavascript\s*:)", std::regex::icase)},
        {"XSS-IFRAME", 5, std::regex(R"((<iframe\b|document\.(cookie|write|location)))", std::regex::icase)},
        {"TRAVERSAL-DOTDOT", 20, std::regex(R"((\.\.[/\\]){2,}|(/etc/passwd|/proc/self/environ))", std::regex::icase)},
        {"TRAVERSAL-ENCODED", 10, std::regex(R"((%2e%2e(%2f|%5c))|(%252e%252e))", std::regex::icase)},
        {"RCE-SHELL", 10, std::regex(R"((\|\s*(sh|bash|nc|curl|wget)\b)|(\$\(.*\))|(`[^`]+`))", std::regex::icase)},
        {"RCE-PHP-WRAPPER", 10, std::regex(R"(\b(php|data|expect|zip|phar)://)", std::regex::icase)},
        {"SSRF-INTERNAL", 10, std::regex(R"(\b(https?://)?(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|169\.254\.169\.254|\[::1\]))", std::regex::icase)},
        {"CRLF", 5, std::regex(R"((\r\n|%0d%0a|%0a\r?))", std::regex::icase)},
    }};
    return R;
}

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Percent-decode up to 3 rounds (catches double-encoding).
std::string percent_decode(const std::string& in) {
    std::string norm = in;
    for (int round = 0; round < 3; ++round) {
        std::string dec;
        dec.reserve(norm.size());
        for (size_t i = 0; i < norm.size(); ++i) {
            if (norm[i] == '%' && i + 2 < norm.size()) {
                int h = hexval(norm[i + 1]);
                int l = hexval(norm[i + 2]);
                if (h >= 0 && l >= 0) {
                    dec.push_back(static_cast<char>(h * 16 + l));
                    i += 2;
                    continue;
                }
            }
            dec.push_back(norm[i] == '+' ? ' ' : norm[i]);
        }
        if (dec == norm) break;
        norm = dec;
    }
    return norm;
}
}  // namespace

WafResult waf_inspect(const std::string& value, int threshold) {
    const std::string norm = percent_decode(value);
    const std::string cands[2] = { value, norm };
    int score = 0;
    std::vector<std::string> hits;
    for (const auto& r : rules()) {
        bool matched = false;
        for (const auto& c : cands) {
            if (std::regex_search(c, r.pat)) { matched = true; break; }
        }
        if (matched) { score += r.sev; hits.push_back(r.id); }
    }
    return { score >= threshold, score, hits };
}
}  // namespace argus
