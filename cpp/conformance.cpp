// Replays spec/vectors/waf-v1.json. The generator emits one field per line, so
// we scan sequentially: capture "payload": "...", then "expectBlocked": bool.
#include "waf.hpp"
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

static std::string unescape_json(const std::string& s) {
    std::string out;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            char c = s[++i];
            switch (c) {
                case 'n': out += '\n'; break;
                case 't': out += '\t'; break;
                case 'r': out += '\r'; break;
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                default: out += c; break;
            }
        } else out += s[i];
    }
    return out;
}

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    std::ifstream f(argv[1]);
    std::string line;
    std::string pendingName, pendingPayload;
    bool havePayload = false;
    int fails = 0, n = 0;
    while (std::getline(f, line)) {
        auto namePos = line.find("\"name\":");
        if (namePos != std::string::npos) {
            auto q1 = line.find('"', namePos + 7);
            auto q2 = line.find('"', q1 + 1);
            if (q1 != std::string::npos && q2 != std::string::npos)
                pendingName = line.substr(q1 + 1, q2 - q1 - 1);
        }
        auto payPos = line.find("\"payload\":");
        if (payPos != std::string::npos) {
            auto q1 = line.find('"', payPos + 10);
            auto q2 = line.find('"', q1 + 1);
            // payload may contain escaped quotes; find closing unescaped quote
            size_t end = q1 + 1;
            while (end < line.size()) {
                if (line[end] == '\\') { end += 2; continue; }
                if (line[end] == '"') break;
                end++;
            }
            pendingPayload = unescape_json(line.substr(q1 + 1, end - q1 - 1));
            havePayload = true;
        }
        auto blkPos = line.find("\"expectBlocked\":");
        if (blkPos != std::string::npos && havePayload) {
            bool expect = line.find("true", blkPos) != std::string::npos;
            n++;
            bool got = argus::waf_inspect(pendingPayload).blocked;
            if (got != expect) { std::cout << "  FAIL " << pendingName << "\n"; fails++; }
            havePayload = false;
        }
    }
    std::cout << (fails == 0 ? "WAF (cpp): all cases passed" : "WAF (cpp): failures")
              << " [" << n << " cases]\n";
    return fails == 0 ? 0 : 1;
}
