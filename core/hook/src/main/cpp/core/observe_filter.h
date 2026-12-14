// observe-only 判定（纯逻辑，无 Android / JNI 依赖）。
//
// 背景：对白名单观测库（libwebviewchromium）的 hook 只记录、不 translate。
// 这里只负责"某个 caller 的 so 基名是否属于观测库"。
// 说明见 docs/代码镜像/core/hook/cpp/core/observe_filter.md
#pragma once

namespace nextvm {
namespace observe {

/**
 * caller 的 so 基名是否属于「只观测不修改」的白名单库。
 *
 * @param caller_basename  diag_caller 输出（so 基名，如 "libwebviewchromium.so"）
 * @param allow_libs_csv   逗号分隔的库名列表（子串匹配，复用 libfilter::list_matches）
 */
bool caller_is_observe_lib(const char* caller_basename, const char* allow_libs_csv);

}  // namespace observe
}  // namespace nextvm
