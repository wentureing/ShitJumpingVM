// 固定 core/observe_filter 的行为：caller 基名 vs 逗号分隔的观测库列表。
//
// 这层从 native-hook.cpp 的 ns_observe_only 搬出来（2026-12-14），
// 目的是可 host 测、且不在 hook 入口里做字符串判断。
#include "lib/observe_filter.h"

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
    using nextvm::observe::caller_is_observe_lib;
    using nextvm::observe::path_is_observe;

    expect(caller_is_observe_lib("libwebviewchromium.so", "libwebviewchromium"), "hit webview");
    expect(caller_is_observe_lib("libmonochrome_64.so", "libmonochrome"), "hit monochrome (Android 15 WebView)");
    expect(caller_is_observe_lib("libwebviewchromium.so", "libbar,libwebviewchromium"), "hit in csv");
    expect(!caller_is_observe_lib("libprobe.so", "libwebviewchromium"), "miss other lib");
    expect(!caller_is_observe_lib(nullptr, "libwebviewchromium"), "null caller");
    expect(!caller_is_observe_lib("libwebviewchromium.so", nullptr), "null csv");
    expect(!caller_is_observe_lib("libwebviewchromium.so", ""), "empty csv");
    expect(!caller_is_observe_lib("libwebviewchromium.so", "libbar,libfoo"), "miss in csv");

    expect(path_is_observe("/data/x/files/wvprobe.html", "wvprobe"), "path hit wvprobe");
    expect(!path_is_observe("/data/x/files/other.html", "wvprobe"), "path miss");
    expect(!path_is_observe(nullptr, "wvprobe"), "path null");
    expect(!path_is_observe("/data/x/files/wvprobe.html", ""), "path empty csv");

    std::printf("observe_filter_test: pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
