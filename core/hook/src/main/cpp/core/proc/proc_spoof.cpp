// /proc spoof 纯逻辑实现（从 native-hook.cpp 逐条搬出，全局状态参数化）。
// 说明见 docs/代码镜像/core/hook/cpp/core/proc/proc_spoof.md
#include "proc_spoof.h"

#include <cstdlib>
#include <cstring>

#include "../path/path_spoof.h"  // transform_maps_line：maps 行变换的唯一实现

namespace nextvm {
namespace procspoof {
namespace {

bool equals(const char* a, const char* b) {
    return a != nullptr && b != nullptr && std::strcmp(a, b) == 0;
}

}  // namespace

Kind match(const MatchParams& p) {
    if (p.suspended) return Kind::kNone;
    if (p.path == nullptr || p.armed_pkg == nullptr || p.armed_pkg[0] == '\0') {
        return Kind::kNone;
    }

    const char* base = nullptr;
    long owner_pid = -1;  // 被请求文件描述的那个 pid
    if (std::strncmp(p.path, "/proc/self/", 11) == 0) {
        base = p.path + 11;
        owner_pid = p.self_pid;
    } else if (std::strncmp(p.path, "/proc/", 6) == 0) {
        char* end = nullptr;
        const long pid = std::strtol(p.path + 6, &end, 10);
        if (end != nullptr && *end == '/') {
            // 自己的 pid，或"被武装 guest 进程"的 pid（fork 出来的子进程检查父进程时读到它）。
            if (pid == p.self_pid || (p.armed_pid != 0 && pid == p.armed_pid)) {
                base = end + 1;
                owner_pid = pid;
            }
        }
    }
    if (base == nullptr) return Kind::kNone;

    if (equals(base, "cmdline")) return Kind::kCmdline;
    if (equals(base, "maps")) return Kind::kMaps;
    if (equals(base, "comm")) return Kind::kComm;
    if (equals(base, "status")) return Kind::kStatus;
    if (equals(base, "stat")) return Kind::kStat;

    // /proc/<pid>/task/<tid>/<file>：线程共享 cmdline，所以任意 tid 都替换；
    // comm/status/stat 只对主线程（tid == pid）替换，其余线程与 stock 进程一样。
    if (std::strncmp(base, "task/", 5) == 0) {
        char* end = nullptr;
        const long tid = std::strtol(base + 5, &end, 10);
        if (end != nullptr && *end == '/') {
            const char* leaf = end + 1;
            if (equals(leaf, "cmdline")) return Kind::kCmdline;
            if (tid == owner_pid) {
                if (equals(leaf, "comm")) return Kind::kComm;
                if (equals(leaf, "status")) return Kind::kStatus;
                if (equals(leaf, "stat")) return Kind::kStat;
            }
        }
    }
    return Kind::kNone;
}

std::string patch_status_text(const std::string& real, const std::string& comm) {
    std::string content = real;
    std::size_t pos = std::string::npos;
    if (content.compare(0, 6, "Name:\t") == 0) {
        pos = 0;
    } else {
        const std::size_t p = content.find("\nName:\t");
        if (p != std::string::npos) pos = p + 1;
    }
    if (pos == std::string::npos) return content;

    const std::size_t line_end = content.find('\n', pos);
    const std::string name_line = "Name:\t" + comm;
    if (line_end == std::string::npos) {
        return content.substr(0, pos) + name_line + "\n";
    }
    return content.substr(0, pos) + name_line + content.substr(line_end);
}

std::string patch_stat_text(const std::string& real, const std::string& comm) {
    const std::size_t open = real.find('(');
    const std::size_t close = real.rfind(')');
    if (open == std::string::npos || close == std::string::npos || close <= open) {
        return real;
    }
    return real.substr(0, open + 1) + comm + real.substr(close);
}

MapsTransform transform_maps_text(const std::string& real, const std::string& pkg) {
    MapsTransform out;
    std::size_t pos = 0;
    while (pos < real.size()) {
        std::size_t nl = real.find('\n', pos);
        const std::size_t end = (nl == std::string::npos) ? real.size() : nl + 1;
        const std::string line = real.substr(pos, end - pos);
        ++out.lines;
        std::string transformed;
        if (nextvm::spoof::transform_maps_line(pkg, line.c_str(), transformed)) {
            out.text += transformed;
        } else {
            ++out.hidden;
        }
        pos = end;
    }
    return out;
}

}  // namespace procspoof
}  // namespace nextvm
