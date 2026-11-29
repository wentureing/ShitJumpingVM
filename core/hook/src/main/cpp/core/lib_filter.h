// 库级 GOT patch 作用域判定（纯逻辑，无 Android / JNI 依赖）。
//
// 判据与顺序逐字搬自 native-hook.cpp 的 patch_library_got（四级过滤）。
// 说明见 docs/代码镜像/core/hook/cpp/core/lib_filter.md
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

/** 逗号分隔列表里是否有"某一项出现在 subject 中"（用于短库名 vs 长路径）。 */
bool list_matches(const char* csv, const char* subject);

/** 逗号分隔列表里是否有与 needle 完全相等的一项（符号名有前缀包含：open ⊂ openat）。 */
bool list_exact(const char* csv, const char* needle);

const char* reason_name(Reason reason);

}  // namespace libfilter
}  // namespace nextvm
