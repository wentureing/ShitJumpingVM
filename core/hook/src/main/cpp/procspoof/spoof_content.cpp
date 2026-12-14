// 模块 procspoof/spoof_content：/proc 伪造内容生成（T6 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "procspoof_api.h"
#include "../state/native_state.h"
#include "../core/proc/proc_spoof.h"
#include "../core/path/path_spoof.h"
#include "../log.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>
#include <fcntl.h>

bool rewrite_virtual_path(const std::string& path, std::string& out,
                                 bool* host_fallback) {
    return nextvm::spoof::rewrite_virtual_path(g_spoofed_package_name, path, out,
                                               host_fallback);
}

std::string build_spoofed_maps() {
    // v86: CM guest + flag file -> REAL maps, untransformed (control
    // experiment, launch112). Covers both guest-side readers (open
    // path and fopen path); the supervisor memfd path already honors
    // the same flag via g_sc_maps_real.
    if (g_v86_maps_real &&
        g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity") {
        std::string real;
        int rfd = real_open != nullptr
                      ? real_open("/proc/self/maps", O_RDONLY)
                      : -1;
        if (rfd >= 0) {
            char buf[4096];
            ssize_t n;
            while ((n = read(rfd, buf, sizeof(buf))) > 0) {
                real.append(buf, static_cast<size_t>(n));
            }
            close(rfd);
        }
        return real;
    }
    // 读文件留在这里；逐行变换与计数在 core/proc_spoof（R2-2 搬出）。
    std::string real;
    int fd = real_open != nullptr ? real_open("/proc/self/maps", O_RDONLY) : -1;
    if (fd < 0) return real;
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        real.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    if (real.empty()) return real;

    const auto t = nextvm::procspoof::transform_maps_text(real, g_spoofed_package_name);
    g_native_stats.maps_lines.fetch_add(t.lines, std::memory_order_relaxed);
    g_native_stats.maps_hidden.fetch_add(t.hidden, std::memory_order_relaxed);
    return t.text;
}

std::string read_whole_file(const char* path) {
    std::string content;
    int fd = real_open != nullptr ? real_open(path, O_RDONLY) : -1;
    if (fd < 0) return content;
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        content.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return content;
}

std::string build_spoofed_status(const char* src_path) {
    const std::string content = read_whole_file(
        src_path != nullptr ? src_path : "/proc/self/status");
    // 文本变换在 core/proc_spoof（R2-2 搬出）
    return nextvm::procspoof::patch_status_text(content,
                                                g_spoofed_package_name.substr(0, 15));
}

std::string build_spoofed_stat(const char* src_path) {
    const std::string content = read_whole_file(
        src_path != nullptr ? src_path : "/proc/self/stat");
    // 文本变换在 core/proc_spoof（R2-2 搬出）
    return nextvm::procspoof::patch_stat_text(content,
                                              g_spoofed_package_name.substr(0, 15));
}

ProcSpoofKind match_proc_spoof(const char* path) {
    nextvm::procspoof::MatchParams p;
    p.path = path;
    p.armed_pkg = g_spoofed_package_name.c_str();
    p.armed_pid = static_cast<long>(g_spoofed_pid);
    p.self_pid = static_cast<long>(getpid());
    p.suspended = g_proc_spoof_suspended.load(std::memory_order_relaxed);
    return nextvm::procspoof::match(p);
}
