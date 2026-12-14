// 固定 core/lib_name 的行为：filename 的四类形态 → basename；dlpi_name 的尾匹配。
//
// 这层以前散在 native-hook.cpp 里，出过"APK 内路径匹配不上导致同步 patch 全被跳过"
// （实测 sync_patch 有值但大量 dlopen 走了异步）。
#include "lib/lib_name.h"

#include <cstdio>
#include <cstring>
#include <string>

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

std::string base(const char* path) {
    char buf[256];
    nextvm::libname::basename_of(path, buf, sizeof(buf));
    return std::string(buf);
}

// B1–B8：basename 的四类形态与边界
void basename_cases() {
    expect(base("libfoo.so") == "libfoo.so", "B1 relative name");
    expect(base("/system/lib64/libfoo.so") == "libfoo.so", "B2 absolute system path");
    expect(base("/data/user/0/com.nextvm.app/files/virtual/data/x/lib/libprobe.so") == "libprobe.so",
           "B3 sandbox path");
    expect(base("/product/app/TrichromeLibrary64/TrichromeLibrary64.apk!/lib/arm64-v8a/"
                "libmonochrome_64.so") == "libmonochrome_64.so",
           "B4 apk-inner path");
    // 注意：dalvik-cache 的文件名形如 `product@app@X@classes.dex`，basename 保留 @ 前缀段，
    // 不是 `classes.dex` —— 这里用普通路径固定"dex 与 .so 无区别"这一点。
    expect(base("/data/dalvik-cache/arm64/classes.dex") == "classes.dex", "B5 dex path");
    expect(base(nullptr) == "", "B6 null -> empty");
    expect(base("") == "", "B7 empty -> empty");
    expect(base("/trailing/slash/") == "", "B8 trailing slash -> empty");
}

// T1–T6：tail_match 的命中与拒绝
void tail_match_cases() {
    using nextvm::libname::tail_match;
    expect(tail_match("/data/app/x/libfoo.so", "libfoo.so"), "T1 tail hit");
    expect(!tail_match("libfoo.so", "libfoo.so"), "T2 same length -> false");
    expect(!tail_match("/data/app/x/mylibfoo.so", "libfoo.so"), "T3 not a / separator -> false");
    expect(tail_match("/a/libfoo.so", "libfoo.so"), "T4 short dir hit");
    expect(!tail_match(nullptr, "libfoo.so"), "T5 null dlpi -> false");
    expect(!tail_match("/a/libfoo.so", ""), "T6 empty want -> false");
}

}  // namespace

int main() {
    basename_cases();
    tail_match_cases();
    std::printf("lib_name: pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
