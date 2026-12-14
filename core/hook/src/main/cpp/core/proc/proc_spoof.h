// /proc spoof 的纯逻辑：路径判定 + status/stat/maps 的文本变换。
// 不读文件、不造 fd、不写日志；IO 与 memfd 留在 native-hook.cpp。
// 说明见 docs/代码镜像/core/hook/cpp/core/proc/proc_spoof.md
#ifndef NEXTVM_CORE_PROC_SPOOF_H
#define NEXTVM_CORE_PROC_SPOOF_H

#include <string>

namespace nextvm {
namespace procspoof {

enum class Kind {
    kNone = 0,
    kCmdline,
    kMaps,
    kComm,
    kStatus,
    kStat
};

// 判定所需的全部外部状态都由调用方传入，保持纯函数（便于 host 测试）。
struct MatchParams {
    const char* path = nullptr;
    const char* armed_pkg = nullptr;  // nativeSpoofProcSelf 记录的 guest 包名；空 = 未武装
    long armed_pid = 0;               // 武装时的 pid；0 = 未知
    long self_pid = 0;                // getpid()
    bool suspended = false;           // nativeSetProcSpoofSuspended
};

// 与原 match_proc_spoof 逐条等价：/proc/self/*、/proc/<self|armed>/*、
// 以及 /proc/<pid>/task/<tid>/*（cmdline 任意 tid；comm/status/stat 仅主线程）。
Kind match(const MatchParams& p);

// /proc/self/status：只把 "Name:\t..." 行替换成 "Name:\t" + comm。comm 由调用方截断。
std::string patch_status_text(const std::string& real, const std::string& comm);

// /proc/<pid>/stat：把首个 '(' 到最后一个 ')' 之间替换成 comm。
std::string patch_stat_text(const std::string& real, const std::string& comm);

// /proc/self/maps：逐行调用 path_spoof::transform_maps_line；计数口径与原 g_native_stats 一致。
struct MapsTransform {
    std::string text;
    int lines = 0;   // 输入行数
    int hidden = 0;  // 被判不可见的行数
};
MapsTransform transform_maps_text(const std::string& real, const std::string& pkg);

}  // namespace procspoof
}  // namespace nextvm

#endif  // NEXTVM_CORE_PROC_SPOOF_H
