// 库级 GOT patch 作用域判定（纯逻辑，无 Android / JNI 依赖）。
//
// 判据与顺序逐字搬自 native-hook.cpp 的 patch_library_got（四级过滤）。
// 说明见 docs/代码镜像/core/hook/cpp/core/lib/lib_filter.md
#pragma once

namespace nextvm {
namespace libfilter {

enum class Decision {
    kPatch,
    kSkip,
};

enum class Reason {
    kNone,          // lib_name == nullptr：原逻辑不做过滤
    kContainerSelf, // 宿主包名下的库 / 容器 native 引擎
    kGraphicsStack, // patch 后 shader 编译 abort
    kAppLib,        // /data/app、/data/user、/virtual
    kSystemLib,     // 其余系统库，由 NS_HOOK_SYSTEM_LIBS 决定
};

struct Verdict {
    Decision decision;
    Reason reason;
};

/** 判定一个库要不要 GOT patch。system_libs_enabled 对应 NS_HOOK_SYSTEM_LIBS。 */
Verdict classify_lib(const char* lib_name, bool system_libs_enabled);

/**
 * 加载监视：对极少数系统库，只放行"加载入口"这一个符号。
 *
 * 目的：让 System.loadLibrary / dlopen 的加载完成事件能被 hooked_android_dlopen_ext 接住。
 * 命中时**只放行该符号**；该库其它符号仍按 classify_lib 的结论 skip。
 * 说明见 docs/设计/设计-嵌合方案v2-联网核实后完善.md §8
 */
struct LoadMonitorVerdict {
    bool allowed;
    const char* lib_substr;  // 命中的规则所对应的库子串（未命中为 nullptr）
};

LoadMonitorVerdict classify_load_monitor(const char* lib_name, const char* sym_name);

/**
 * 该库是否在加载监视名单里（只匹配库名，不看符号）。
 * 用于库级过滤：命中时必须**继续处理**该库（否则到不了符号循环，监视永不生效）。
 */
bool is_load_monitor_lib(const char* lib_name);

/**
 * 库级过滤的最终结论：**这个库是否要继续处理（进入符号循环）**。
 *
 * 修的是缺陷：`classify_lib` 返回 kSkip 时若直接 return，就走不到符号循环，
 * 加载监视（M1/M2）永远不生效。四个 bug 里有三个都出在这条短路链上。
 * 顺序与 native-hook.cpp 一致：图形栈/容器自身一律跳过；监视库例外；诊断/白名单例外。
 */
bool should_process_lib(const char* lib_name, Decision decision, Reason reason,
                        bool monitor_enabled, bool diag_enabled, bool lib_allow_hit);

/**
 * install_hooks_callback 里的硬编码"跳过 libart.so"（历史 RELRO 顾虑）。
 * 监视库命中时必须返回 false（不跳过），否则 M1 永远打不上。
 */
bool is_hardcoded_skip_lib(const char* lib_name, bool monitor_enabled);

/**
 * 重定位表条目是否应处理。
 *
 * 修的是缺陷：`.rela.dyn` 里除 GLOB_DAT 还有 RELATIVE/ABS64/COPY，
 * 它们的 r_offset 未必是函数指针，误 patch 会让后续调用跳到错误地址（实测 SIGSEGV）。
 * table_index: 0 = .rela.plt（全是 JUMP_SLOT，保持原行为），1 = .rela.dyn。
 */
bool should_patch_reloc(int table_index, unsigned r_type, bool is_aarch64);

/** 逗号分隔列表里是否有"某一项出现在 subject 中"（用于短库名 vs 长路径）。 */
bool list_matches(const char* csv, const char* subject);

/** 逗号分隔列表里是否有与 needle 完全相等的一项（符号名有前缀包含：open ⊂ openat）。 */
bool list_exact(const char* csv, const char* needle);

const char* reason_name(Reason reason);

}  // namespace libfilter
}  // namespace nextvm
