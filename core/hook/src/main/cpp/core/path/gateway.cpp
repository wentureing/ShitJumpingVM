// 路径网关（PathGateway）骨架实现 —— 2026-12-15；纯逻辑，无 Android/JNI 依赖。
#include "gateway.h"
#include "path_spoof.h"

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

namespace {

bool is_same_or_child(const std::string& p, const std::string& root) {
    if (root.empty()) return false;
    std::string r = root;
    while (!r.empty() && r.back() == '/') r.pop_back();
    if (r.empty()) return false;
    if (p == r) return true;
    if (p.size() <= r.size()) return false;
    return p.compare(0, r.size(), r) == 0 && p[r.size()] == '/';
}

}  // namespace

Decision resolve(const std::string& path,
                 const RuleTable& rules,
                 const HiddenSet& hidden,
                 const std::vector<std::string>& terminal_roots) {
    Decision d;
    // 1) 词法规范化（折叠 . / ..）
    const std::string p = normalize_lexical(path);
    d.path = p;

    // 2) terminal 根：命中即 PASS（幂等出口，永不再翻译）
    for (const auto& t : terminal_roots) {
        if (is_same_or_child(p, t)) {
            d.action = Action::PASS;
            d.reason = "terminal";
            return d;
        }
    }

    // 3) hidden：**子树**（前缀+边界，不再 exact）→ DENY
    //    errno 口径（用户 2026-12-15：以 AOSP 为准）：容器/宿主路径在真机上本来不存在 → ENOENT(2)。
    //    其它“存在但无权限”的场景应给 EACCES，不在此统一。
    for (const auto& h : hidden) {
        if (is_same_or_child(p, h)) {
            d.action = Action::DENY;
            d.err = 2;  // ENOENT
            d.reason = "hidden";
            return d;
        }
    }

    // 4) 规则最长前缀 → MAP（含 alias 等价族）
    const std::string mapped = nextvm::spoof::redirect_path_with_alias(rules, p);
    if (!mapped.empty()) {
        // 5) 目标合法性：给了 terminal 根时必须落在其中，否则视作越界 → DENY(ENOENT)
        if (!terminal_roots.empty()) {
            bool inside = false;
            for (const auto& t : terminal_roots) {
                if (is_same_or_child(mapped, t)) { inside = true; break; }
            }
            if (!inside) {
                d.action = Action::DENY;
                d.err = 2;
                d.reason = "escape";
                return d;
            }
        }
        d.action = Action::MAP;
        d.path = mapped;
        d.reason = "rule";
        return d;
    }

    d.action = Action::PASS;
    d.reason = "unmapped";
    return d;
}

}  // namespace path
}  // namespace nextvm
