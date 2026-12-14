// 库级 GOT patch 作用域判定实现（逐字搬自 native-hook.cpp 的 patch_library_got 四级过滤）。
// 说明见 docs/代码镜像/core/hook/cpp/core/lib/lib_filter.md
#include "lib_filter.h"

#include <cstring>
#include <string>

namespace nextvm {
namespace libfilter {

namespace {

bool has(const char* s, const char* needle) {
    return std::strstr(s, needle) != nullptr;
}

// 加载入口白名单：库名子串 -> 只放行这一个符号。
// libart.so：Runtime.nativeLoad 经它的 PLT 调 android_dlopen_ext。
// libdl.so：android_dlopen_ext 的薄封装转调 __loader_android_dlopen_ext。
struct LoadMonitorRule {
    const char* lib_substr;
    const char* sym_exact;
};
constexpr LoadMonitorRule kLoadMonitorRules[] = {
    {"libart.so", "android_dlopen_ext"},
    {"libdl.so", "__loader_android_dlopen_ext"},
};

}  // namespace

bool is_load_monitor_lib(const char* lib_name) {
    if (lib_name == nullptr) return false;
    for (const LoadMonitorRule& r : kLoadMonitorRules) {
        if (has(lib_name, r.lib_substr)) return true;
    }
    return false;
}

bool should_process_lib(const char* lib_name, Decision decision, Reason reason,
                        bool monitor_enabled, bool diag_enabled, bool lib_allow_hit) {
    if (decision == Decision::kPatch) return true;
    // skip 分支：图形栈/容器自身即使命中监视也不碰（历史事故：patch 图形栈 SIGABRT）
    if (reason == Reason::kGraphicsStack) return false;
    if (reason == Reason::kContainerSelf) return false;
    if (monitor_enabled && is_load_monitor_lib(lib_name)) return true;
    // 诊断全量 / G3 白名单：系统库也 patch（只 patch 允许的符号）
    return diag_enabled || lib_allow_hit;
}

bool is_hardcoded_skip_lib(const char* lib_name, bool monitor_enabled) {
    if (lib_name == nullptr) return false;
    if (!has(lib_name, "libart.so")) return false;
    return !(monitor_enabled && is_load_monitor_lib(lib_name));
}

bool should_patch_reloc(int table_index, unsigned r_type, bool is_aarch64) {
    // .rela.plt：全是 JUMP_SLOT，保持历史行为不做类型判断
    if (table_index == 0) return true;
    // .rela.dyn：只有 GLOB_DAT 是"全局函数指针"；其它类型改了会崩
    if (!is_aarch64) return false;
    return r_type == 1025u;
}

LoadMonitorVerdict classify_load_monitor(const char* lib_name, const char* sym_name) {
    if (lib_name == nullptr || sym_name == nullptr) return {false, nullptr};
    for (const LoadMonitorRule& r : kLoadMonitorRules) {
        if (has(lib_name, r.lib_substr) && std::strcmp(sym_name, r.sym_exact) == 0) {
            return {true, r.lib_substr};
        }
    }
    return {false, nullptr};
}

Verdict classify_lib(const char* lib_name, bool system_libs_enabled) {
    // 原逻辑：lib_name == nullptr 时整段过滤被跳过（照常 patch）
    if (lib_name == nullptr) return {Decision::kPatch, Reason::kNone};

    // 1) 容器自身：宿主包名下的库 或 容器 native 引擎
    if (has(lib_name, "com.nextvm.app") || has(lib_name, "libnextvm")) {
        return {Decision::kSkip, Reason::kContainerSelf};
    }

    // 2) 图形栈：patch 后 shader 编译 abort（六级判据，顺序照搬）
    if (has(lib_name, "libGLES") || has(lib_name, "libEGL") ||
        has(lib_name, "eglSubDriver") || has(lib_name, "libvulkan") ||
        has(lib_name, "vulkan.adreno") || has(lib_name, "libllvm-glnext")) {
        return {Decision::kSkip, Reason::kGraphicsStack};
    }

    // 3) 应用/沙箱库：始终 patch
    if (has(lib_name, "/data/app/") || has(lib_name, "/data/user/") ||
        has(lib_name, "/virtual/")) {
        return {Decision::kPatch, Reason::kAppLib};
    }

    // 4) 其余系统库：由 NS_HOOK_SYSTEM_LIBS 决定
    return {system_libs_enabled ? Decision::kPatch : Decision::kSkip,
            Reason::kSystemLib};
}

bool list_exact(const char* csv, const char* needle) {
    if (csv == nullptr || needle == nullptr || needle[0] == '\0') return false;
    const std::size_t n = std::strlen(needle);
    const char* p = csv;
    while (*p != '\0') {
        const char* comma = std::strchr(p, ',');
        const std::size_t len = (comma != nullptr) ? static_cast<std::size_t>(comma - p)
                                                   : std::strlen(p);
        if (len == n && std::strncmp(p, needle, n) == 0) return true;
        if (comma == nullptr) break;
        p = comma + 1;
    }
    return false;
}

bool list_matches(const char* csv, const char* subject) {
    if (csv == nullptr || subject == nullptr || subject[0] == '\0') return false;
    const char* p = csv;
    while (*p != '\0') {
        const char* comma = std::strchr(p, ',');
        const std::size_t len = (comma != nullptr) ? static_cast<std::size_t>(comma - p)
                                                   : std::strlen(p);
        if (len > 0) {
            const std::string item(p, len);
            if (std::strstr(subject, item.c_str()) != nullptr) return true;
        }
        if (comma == nullptr) break;
        p = comma + 1;
    }
    return false;
}

const char* reason_name(Reason reason) {
    switch (reason) {
        case Reason::kNone:          return "none";
        case Reason::kContainerSelf: return "container_self";
        case Reason::kGraphicsStack: return "graphics_stack";
        case Reason::kAppLib:        return "app_lib";
        case Reason::kSystemLib:     return "system_lib";
    }
    return "unknown";
}

}  // namespace libfilter
}  // namespace nextvm
