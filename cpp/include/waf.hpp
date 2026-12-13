#pragma once
#include <string>
#include <vector>
namespace argus {
struct WafResult { bool blocked; int score; std::vector<std::string> hits; };
WafResult waf_inspect(const std::string& value, int block_threshold = 20);
}
