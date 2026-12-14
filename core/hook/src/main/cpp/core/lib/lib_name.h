// 库名匹配纯逻辑（无 Android / JNI 依赖）。
//
// 用途：在 dlopen 返回点把"刚加载的库"与 dl_iterate_phdr 的 dlpi_name 对上。
// 为什么要单独处理：dlopen 的 filename 有四类形态（相对名 / 绝对路径 / 沙箱路径 /
// "...apk!/lib/.../libfoo.so" 的 APK 内路径），而 dlpi_name 总是解压后的真实路径。
//
// 说明见 docs/代码镜像/core/hook/cpp/core/lib/lib_name.md
#pragma once

#include <cstddef>

namespace nextvm {
namespace libname {

/**
 * 取路径的最后一段（basename）。
 *
 * - 先剥掉 APK 内路径：`X.apk!/lib/arm64-v8a/libfoo.so` → 取 `!/` 之后的部分；
 * - 再取最后一个 `/` 之后。
 *
 * 覆盖四类实测形态：`libfoo.so` / `/system/lib64/libfoo.so` /
 * `/data/user/0/<host>/files/virtual/data/<inst>/lib/libprobe.so` /
 * `/product/app/T.apk!/lib/arm64-v8a/libmonochrome_64.so`
 */
void basename_of(const char* path, char* out, size_t cap);

/**
 * `dlpi_name` 是否以 `/<want_basename>` 结尾（即末段与 want 完全相同）。
 *
 * `want_basename` 不应含 `/`；含 `/` 时按字面比较末段，通常不会命中。
 * 返回 false 的情形：任一参数为空、want 为空、dlpi_name 不更长、末段不等、分隔符不是 '/'。
 */
bool tail_match(const char* dlpi_name, const char* want_basename);

}  // namespace libname
}  // namespace nextvm
