// 路径网关（PathGateway）骨架实现 —— 2026-12-15；纯逻辑，无 Android/JNI 依赖。
#include "gateway.h"

#include <vector>

namespace nextvm {
namespace path {

std::string normalize_lexical(const std::string& path) {
    if (path.empty()) return "";
    const bool absolute = path[0] == '/';
    std::vector<std::string> segs;
    size_t i = 0;
    while (i < path.size()) {
        size_t j = path.find('/', i);
        if (j == std::string::npos) j = path.size();
        std::string seg = path.substr(i, j - i);
        if (seg.empty() || seg == ".") {
            // skip
        } else if (seg == "..") {
            if (!segs.empty() && segs.back() != "..") {
                segs.pop_back();
            } else if (!absolute) {
                segs.push_back("..");
            }
        } else {
            segs.push_back(seg);
        }
        i = j + 1;
    }
    std::string out;
    for (const auto& s : segs) {
        if (out.empty()) out = s;
        else out += "/" + s;
    }
    if (absolute) out = "/" + out;
    if (out.empty()) return absolute ? "/" : ".";
    return out;
}

Decision resolve(const std::string& path,
                 const RuleTable& rules,
                 const HiddenSet& hidden,
                 const std::vector<std::string>& terminal_roots) {
    (void)rules;
    (void)hidden;
    (void)terminal_roots;
    // TODO(2026-12-15)：按设计文档 §六 6.3 逐步填充：
    //   1) p = normalize_lexical(path)
    //   2) 命中 terminal_roots → PASS
    //   3) 命中 hidden（子树/前缀）→ DENY, err=2(ENOENT), reason="hidden"
    //   4) redirect_path(rules, p) → 非空则 MAP
    //   5) MAP 后仍在沙箱根内（调用方传 terminal_roots 判断）→ 否则 DENY, err=2
    Decision d;
    d.action = Action::PASS;
    d.path = normalize_lexical(path);
    d.reason = "skeleton";
    return d;
}

}  // namespace path
}  // namespace nextvm
