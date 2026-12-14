// /proc/self/maps 行解析（纯逻辑，无 libc / Android / JNI 依赖）。
//
// 从 native-hook.cpp 的 sc_v91_snapshot 内联解析搬出（2026-12-14）。
// 说明见 docs/代码镜像/core/hook/cpp/core/proc/maps_line.md
#pragma once

namespace nextvm {
namespace mapsline {

/** 解析结果：pathname 指向入参 line 内部（生命周期随 line）。 */
struct Parsed {
    unsigned long start = 0;
    unsigned long end = 0;
    char perms[5] = {0, 0, 0, 0, 0};  // "r-xp" 等 4 字符 + NUL
    const char* pathname = "";        // 可能为 ""（匿名）
};

/** 解析一行 maps（"start-end perms offset dev inode [pathname]"）。成功 = 至少拿到 start/end/4 位 perms。 */
bool parse(const char* line, Parsed* out);

/** 可执行且有长度：perms[2]=='x' && end > start（原 sc_v91_snapshot 的筛选条件）。 */
bool is_exec(const Parsed& p);

/** 匿名或特殊：[ 开头或空 pathname（原 is_anon 判断）。 */
bool is_anon(const Parsed& p);

}  // namespace mapsline
}  // namespace nextvm
