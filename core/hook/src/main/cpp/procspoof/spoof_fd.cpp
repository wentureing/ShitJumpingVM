// 模块 procspoof/spoof_fd：/proc 伪造 fd 构造（T6 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "procspoof_api.h"
#include "../state/native_state.h"
#include "../log.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#include <fcntl.h>

bool write_all_fd(int fd, const char* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

int make_proc_spoof_fd(ProcSpoofKind kind, const char* src_path) {
    int fd = -1;
#ifdef SYS_memfd_create
    fd = static_cast<int>(syscall(SYS_memfd_create, "proc", MFD_CLOEXEC));
#endif
    FILE* tmp = nullptr;
    if (fd < 0) {
        tmp = tmpfile();
        if (tmp == nullptr) return -1;
        fd = fileno(tmp);
    }

    bool ok = true;
    if (kind == PROC_SPOOF_CMDLINE) {
        ok = write_all_fd(fd, g_spoofed_package_name.c_str(),
                          g_spoofed_package_name.length() + 1);
    } else if (kind == PROC_SPOOF_COMM) {
        std::string comm = g_spoofed_package_name.substr(0, 15) + "\n";
        ok = write_all_fd(fd, comm.c_str(), comm.length());
    } else if (kind == PROC_SPOOF_MAPS) {
        std::string content = build_spoofed_maps();
        ok = !content.empty() && write_all_fd(fd, content.data(), content.size());
    } else if (kind == PROC_SPOOF_STATUS) {
        std::string content = build_spoofed_status(src_path);
        ok = !content.empty() && write_all_fd(fd, content.data(), content.size());
    } else if (kind == PROC_SPOOF_STAT) {
        std::string content = build_spoofed_stat(src_path);
        ok = !content.empty() && write_all_fd(fd, content.data(), content.size());
    }

    if (!ok) {
        if (tmp != nullptr) fclose(tmp); else close(fd);
        return -1;
    }

    lseek(fd, 0, SEEK_SET);
    if (tmp != nullptr) {
        // dup so the caller owns an fd independent of the tmpfile's FILE;
        // the shared offset was just rewound to 0.
        int out = dup(fd);
        fclose(tmp);
        fd = out;
    }

    if (fd >= 0) {
        g_native_stats.spoof_calls.fetch_add(1, std::memory_order_relaxed);
        static int logged_cmdline = 0, logged_maps = 0, logged_comm = 0, logged_status = 0, logged_stat = 0;
        int* counter = &logged_cmdline;
        const char* name = "cmdline";
        if (kind == PROC_SPOOF_MAPS) { counter = &logged_maps; name = "maps"; }
        else if (kind == PROC_SPOOF_COMM) { counter = &logged_comm; name = "comm"; }
        else if (kind == PROC_SPOOF_STATUS) { counter = &logged_status; name = "status"; }
        else if (kind == PROC_SPOOF_STAT) { counter = &logged_stat; name = "stat"; }
        if (*counter < 3) {
            (*counter)++;
            LOGI("open: served spoofed /proc/self/%s (pkg=%s)", name,
                 g_spoofed_package_name.c_str());
        }
    }
    return fd;
}
