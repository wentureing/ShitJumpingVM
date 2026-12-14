// 固定 core/maps_line 的行为：maps 行解析 / 可执行判定 / 匿名判定。
//
// 从 native-hook.cpp 的 sc_v91_snapshot 内联解析搬出（2026-12-14）。
#include "proc/maps_line.h"

#include <cstdio>

namespace {

int g_fail = 0;
int g_pass = 0;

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
    using namespace nextvm::mapsline;

    Parsed p;
    expect(parse("7f0000000000-7f0000001000 r-xp 00000000 00:00 0 ", &p), "parse anon exec");
    expect(p.start == 0x7f0000000000UL && p.end == 0x7f0000001000UL, "range");
    expect(p.perms[0] == 'r' && p.perms[2] == 'x', "perms");
    expect(is_exec(p), "is_exec anon");
    expect(is_anon(p), "is_anon empty");

    expect(parse("7f0000000000-7f0000001000 r--p 00000000 fd:00 123 /data/app/foo/lib.so", &p),
           "parse with path");
    expect(!is_exec(p), "r--p not exec");
    expect(!is_anon(p), "path not anon");
    expect(p.pathname[0] == '/', "pathname starts with /");

    expect(parse("7ffe000-7fff000 r-xp 00000000 00:00 0 [vdso]", &p), "vdso");
    expect(is_exec(p), "vdso exec");
    expect(is_anon(p), "[vdso] treated as anon");

    expect(!parse("garbage", &p), "bad line");
    expect(!parse(nullptr, &p), "null line");

    std::printf("maps_line_test: pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
