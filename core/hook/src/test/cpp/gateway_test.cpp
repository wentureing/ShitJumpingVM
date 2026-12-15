// gateway_test（2026-12-15）：PathGateway 骨架步骤 1–3 的 host 向量
// 1) normalize_lexical  2) terminal → PASS  3) hidden 子树 → DENY(ENOENT)
#include "path/gateway.h"

#include <cstdio>

namespace {

int g_pass = 0;
int g_fail = 0;

void expect(bool cond, const char* what) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("FAIL: %s\n", what);
    }
}

}  // namespace

int main() {
    using namespace nextvm::path;

    // ---- 1) normalize_lexical ----
    expect(normalize_lexical("/a//b/./c") == "/a/b/c", "normalize dots + double slash");
    expect(normalize_lexical("/a/b/../c") == "/a/c", "normalize ..");
    expect(normalize_lexical("/../../a") == "/a", "root .. stays at root");
    expect(normalize_lexical("/a/b/") == "/a/b", "strip trailing slash");
    expect(normalize_lexical("a/./b") == "a/b", "relative kept relative");
    expect(normalize_lexical("../a") == "../a", "relative .. kept");
    expect(normalize_lexical("/") == "/", "root unchanged");

    // ---- 2) terminal → PASS ----
    RuleTable rules;
    rules["/data/user/0/com.sandbox.probe/"] = "/sandbox/";
    HiddenSet hidden;
    hidden.insert("/data/user/0/com.nextvm.app");
    std::vector<std::string> terminals = {"/sandbox", "/storage/emulated/0/vsandbox"};
    {
        Decision d = resolve("/sandbox/files/x.html", rules, hidden, terminals);
        expect(d.action == Action::PASS && std::string(d.reason) == "terminal",
               "terminal root passes");
    }
    {
        Decision d = resolve("/storage/emulated/0/vsandbox/mark.via/x", rules, hidden, terminals);
        expect(d.action == Action::PASS && std::string(d.reason) == "terminal",
               "vsandbox terminal passes");
    }

    // ---- 2.5) 规则命中 → MAP ----
    {
        Decision d = resolve("/data/user/0/com.sandbox.probe/files/x.html", rules, hidden, terminals);
        expect(d.action == Action::MAP && d.path == "/sandbox/files/x.html" &&
                   std::string(d.reason) == "rule",
               "rule maps into sandbox");
    }

    // ---- 2.6) alias 等价族：/data/user/0/ ↔ /data/data/ ----
    {
        RuleTable rules2;
        rules2["/data/data/com.sandbox.probe/"] = "/sandbox/";
        Decision d = resolve("/data/user/0/com.sandbox.probe/files/y.html", rules2, hidden, terminals);
        expect(d.action == Action::MAP && d.path == "/sandbox/files/y.html",
               "alias /data/user/0 -> /data/data rule");
    }

    // ---- 2.7) 目标越界 → DENY(escape) ----
    {
        RuleTable rules3;
        rules3["/data/user/0/com.sandbox.probe/"] = "/outside/";
        Decision d = resolve("/data/user/0/com.sandbox.probe/files/z.html", rules3, hidden, terminals);
        expect(d.action == Action::DENY && d.err == 2 && std::string(d.reason) == "escape",
               "mapped target outside terminals denied");
    }

    // ---- 3) hidden 子树 → DENY, ENOENT ----
    {
        Decision d = resolve("/data/user/0/com.nextvm.app", rules, hidden, terminals);
        expect(d.action == Action::DENY && d.err == 2 && std::string(d.reason) == "hidden",
               "hidden exact denied");
    }
    {
        Decision d = resolve("/data/user/0/com.nextvm.app/files/virtual/x", rules, hidden, terminals);
        expect(d.action == Action::DENY && d.err == 2, "hidden subtree denied");
    }
    {
        // 边界：/data/user/0/com.nextvm.app2 不得被 /data/user/0/com.nextvm.app 误伤
        Decision d = resolve("/data/user/0/com.nextvm.app2/x", rules, hidden, terminals);
        expect(d.action == Action::PASS, "hidden boundary not over-matched");
    }
    {
        // 规范化后可识别逃逸（../ 折叠后落在 hidden 里）
        Decision d = resolve("/data/user/0/com.sandbox.probe/../com.nextvm.app/files", rules,
                             hidden, terminals);
        expect(d.action == Action::DENY && d.err == 2, "normalized escape into hidden denied");
    }

    // ---- 4) 未命中 → PASS（MAP 尚未接入）----
    {
        Decision d = resolve("/system/lib64/libc.so", rules, hidden, terminals);
        expect(d.action == Action::PASS && std::string(d.reason) == "unmapped",
               "unmapped passes");
    }

    std::printf("gateway_test: pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
