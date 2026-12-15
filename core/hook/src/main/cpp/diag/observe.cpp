// 模块 diag/observe：ns_open_diag_enabled / ns_lib_allow_hit_locked / ns_lib_allow_hit / ns_lib_allow_configured / ns_allow_symbol / ns_observe_only（T3 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "diag_api.h"
#include "../state/native_state.h"
#include "../log.h"
#include "../core/lib/lib_filter.h"
#include "../core/lib/observe_filter.h"

#include <cstring>
#include <mutex>
#include <string>
#include <sys/system_properties.h>

bool ns_open_diag_enabled() {
    static int cached = -1;
    if (cached < 0) {
        char v[PROP_VALUE_MAX] = {0};
        __system_property_get("debug.nextvm.openDiag", v);
        cached = (v[0] == '1') ? 1 : 0;
    }
    return cached != 0;
}

bool ns_lib_allow_hit_locked(const char* lib_name) {
    if (lib_name == nullptr || g_lib_allow_libs.empty()) return false;
    if (!g_lib_allow_pkg.empty() && g_spoofed_package_name.empty()) return false;
    if (!g_lib_allow_pkg.empty() &&
        !nextvm::libfilter::list_matches(g_lib_allow_pkg.c_str(),
                                         g_spoofed_package_name.c_str()))
        return false;
    return nextvm::libfilter::list_matches(g_lib_allow_libs.c_str(), lib_name);
}

bool ns_lib_allow_hit(const char* lib_name) {
    std::lock_guard<std::mutex> lock(g_allow_mutex);
    return ns_lib_allow_hit_locked(lib_name);
}

bool ns_lib_allow_configured() {
    std::lock_guard<std::mutex> lock(g_allow_mutex);
    return !g_lib_allow_libs.empty();
}

bool ns_allow_symbol(const char* sym_name) {
    std::lock_guard<std::mutex> lock(g_allow_mutex);
    if (!g_lib_allow_syms.empty())
        return nextvm::libfilter::list_exact(g_lib_allow_syms.c_str(), sym_name);
    return strcmp(sym_name, "open") == 0 || strcmp(sym_name, "openat") == 0;
}

bool ns_observe_only(void* caller_ret) {
    // 快路径（非观测 guest）：一次 atomic load 就退出（无 dladdr、无锁）
    if (!g_observe_armed.load(std::memory_order_relaxed)) return false;
    // 2026-12-15：translate 开关（运行时属性，免重编译/重装）——
    // debug.nextvm.libTranslate=1 时白名单库不再走 observe-only，而是走正常翻译路径。
    {
        static int s_translate = -1;
        if (s_translate < 0) {
            char v[PROP_VALUE_MAX] = {0};
            __system_property_get("debug.nextvm.libTranslate", v);
            s_translate = (v[0] == '1') ? 1 : 0;
        }
        if (s_translate == 1) return false;
    }
    if (caller_ret == nullptr) return false;
    char who[128] = "?";
    diag_caller(caller_ret, who, sizeof(who));
    bool hit;
    {
        // 直接在锁内取 c_str，避免每次命中都拷贝/分配 std::string（热路径规则 21）。
        std::lock_guard<std::mutex> lock(g_allow_mutex);
        hit = nextvm::observe::caller_is_observe_lib(who, g_lib_allow_libs.c_str());
    }
    if (hit) {
        g_observe_hits.fetch_add(1, std::memory_order_relaxed);
        // 关键路径一次性日志（不是每次 I/O 都打）：验证 observe-only 在产物里真的走到了。
        static bool logged = false;
        if (!logged) {
            logged = true;
            LOGI("diag/observe: observe-only hit who=%s", who);
        }
    }
    return hit;
}
