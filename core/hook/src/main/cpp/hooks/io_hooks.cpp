// 模块 hooks/io_hooks（T5 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "hooks_api.h"
#include "../state/native_state.h"
#include "../diag/diag_api.h"
#include "../path/path_api.h"
#include "../procspoof/procspoof_api.h"
#include "../log.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

int hooked_open(const char* path, int flags, ...) {
    if (ns_observe_only(__builtin_return_address(0))) {
        int r;
        if (flags & O_CREAT) {
            va_list args;
            va_start(args, flags);
            mode_t mode = static_cast<mode_t>(va_arg(args, int));
            va_end(args);
            r = real_open(path, flags, mode);
        } else {
            r = real_open(path, flags);
        }
        wv_read_trace("open", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
        ns_trace_libc_call("open", -1, path, flags, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    // Check hidden paths
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    // Serve spoofed /proc/self files — packer shells read cmdline/maps
    // via open() during their environment checks, long before any Java
    // code runs. Only fopen() was spoofed previously, which native code
    // rarely uses.
    if ((flags & O_ACCMODE) == O_RDONLY) {
        ProcSpoofKind kind = match_proc_spoof(path);
        if (kind != PROC_SPOOF_NONE) {
            int fd = make_proc_spoof_fd(kind, path);
            if (fd >= 0) return fd;
        }
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    if (!redirected.empty()) {
        LOGD("open: %s -> %s", path, actual_path);
    }

    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode_t mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
        int r = real_open(actual_path, flags, mode);
        wv_read_trace("open", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
        ns_trace_libc_call("open", -1, path, flags, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), actual_path);
        return r;
    }
    int r = real_open(actual_path, flags);
    wv_read_trace("open", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
    ns_trace_libc_call("open", -1, path, flags, r, r < 0 ? errno : 0,
                        __builtin_return_address(0), actual_path);
    return r;
}

int hooked_openat(int dirfd, const char* path, int flags, ...) {
    if (ns_observe_only(__builtin_return_address(0))) {
        int r;
        if (flags & O_CREAT) {
            va_list args;
            va_start(args, flags);
            mode_t mode = static_cast<mode_t>(va_arg(args, int));
            va_end(args);
            r = real_openat(dirfd, path, flags, mode);
        } else {
            r = real_openat(dirfd, path, flags);
        }
        wv_read_trace("openat", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
        ns_trace_libc_call("openat", dirfd, path, flags, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    // Serve spoofed /proc/self files for absolute paths (dirfd is
    // ignored for absolute paths by the kernel anyway).
    if (path != nullptr && path[0] == '/' && (flags & O_ACCMODE) == O_RDONLY) {
        ProcSpoofKind kind = match_proc_spoof(path);
        if (kind != PROC_SPOOF_NONE) {
            int fd = make_proc_spoof_fd(kind, path);
            if (fd >= 0) return fd;
        }
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    if (!redirected.empty()) {
        LOGD("openat: %s -> %s", path, actual_path);
    }

    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode_t mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
        int r = real_openat(dirfd, actual_path, flags, mode);
        wv_read_trace("openat", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
        ns_trace_libc_call("openat", dirfd, path, flags, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), actual_path);
        return r;
    }
    int r = real_openat(dirfd, actual_path, flags);
    wv_read_trace("openat", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
    ns_trace_libc_call("openat", dirfd, path, flags, r, r < 0 ? errno : 0,
                        __builtin_return_address(0), actual_path);
    return r;
}

int hooked_access(const char* path, int mode) {
    if (ns_observe_only(__builtin_return_address(0))) {
        const int r = real_access(path, mode);
        ns_trace_libc_call("access", -1, path, mode, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    const int r = real_access(actual_path, mode);
    ns_trace_libc_call("access", -1, path, mode, r, r < 0 ? errno : 0,
                        __builtin_return_address(0), actual_path);
    return r;
}

int hooked_stat(const char* path, struct stat* buf) {
    if (ns_observe_only(__builtin_return_address(0))) {
        const int r = real_stat(path, buf);
        ns_trace_libc_call("stat", -1, path, 0, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    const int r = real_stat(actual_path, buf);
    ns_trace_libc_call("stat", -1, path, 0, r, r < 0 ? errno : 0,
                        __builtin_return_address(0), actual_path);
    return r;
}

int hooked_lstat(const char* path, struct stat* buf) {
    if (ns_observe_only(__builtin_return_address(0))) {
        const int r = real_lstat(path, buf);
        ns_trace_libc_call("lstat", -1, path, 0, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    const int r = real_lstat(actual_path, buf);
    ns_trace_libc_call("lstat", -1, path, 0, r, r < 0 ? errno : 0,
                        __builtin_return_address(0), actual_path);
    return r;
}

ssize_t hooked_readlink(const char* path, char* buf, size_t bufsiz) {
    if (ns_observe_only(__builtin_return_address(0))) {
        const ssize_t r = real_readlink(path, buf, bufsiz);
        ns_trace_libc_call("readlink", -1, path, 0, static_cast<int>(r), r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    // Spoof /proc/self/exe
    if (is_proc_self_path(path) && strcmp(path, "/proc/self/exe") == 0 &&
        !g_spoofed_package_name.empty()) {
        // Return a fake exe path
        std::string fake = "/system/bin/app_process64";
        size_t len = fake.length();
        if (len > bufsiz) len = bufsiz;
        memcpy(buf, fake.c_str(), len);
        return static_cast<ssize_t>(len);
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    ssize_t n = real_readlink(actual_path, buf, bufsiz);
    // When spoofing is armed, rewrite the RESULT if it names a virtual
    // path. Directory enumerators learn the world from readlink targets
    // (above all the /proc/*/fd symlink walk a packer shell performs),
    // not from the paths passed in — fd targets must not leak the host
    // layout, other guests' identities, or the word "virtual".
    if (n > 0 && !g_spoofed_package_name.empty()) {
        std::string target(buf, static_cast<size_t>(n));
        std::string rewritten;
        if (rewrite_virtual_path(target, rewritten)) {
            size_t len = rewritten.length();
            if (len > bufsiz) len = bufsiz;
            memcpy(buf, rewritten.c_str(), len);
            static int logged = 0;
            if (logged < 5) {
                logged++;
                LOGI("readlink: rewrote target %s -> %s",
                     target.c_str(), rewritten.c_str());
            }
            return static_cast<ssize_t>(len);
        }
    }
    return n;
}

FILE* hooked_fopen(const char* path, const char* mode) {
    if (ns_observe_only(__builtin_return_address(0))) {
        return real_fopen(path, mode);
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return nullptr;
    }

    // Spoof /proc/<pid>/stat and /proc/<pid>/task/<tid>/{cmdline,comm,
    // status,stat} through the shared matcher — the per-file branches
    // below only cover the top-level /proc/self forms.
    {
        ProcSpoofKind kind = match_proc_spoof(path);
        if (kind == PROC_SPOOF_STAT ||
            (kind != PROC_SPOOF_NONE && strstr(path, "/task/") != nullptr)) {
            int fd = make_proc_spoof_fd(kind, path);
            if (fd >= 0) {
                FILE* f = fdopen(fd, mode != nullptr ? mode : "r");
                if (f != nullptr) return f;
                close(fd);
            }
        }
    }

    // Spoof /proc/self/cmdline
    if (is_proc_self_path(path) && strcmp(path, "/proc/self/cmdline") == 0 &&
        !g_spoofed_package_name.empty()) {
        // Create a temp file with spoofed cmdline
        FILE* tmp = tmpfile();
        if (tmp) {
            fwrite(g_spoofed_package_name.c_str(), 1, g_spoofed_package_name.length() + 1, tmp);
            fseek(tmp, 0, SEEK_SET);
            return tmp;
        }
    }

    // Spoof /proc/self/comm
    if (is_proc_self_path(path) && strcmp(path, "/proc/self/comm") == 0 &&
        !g_spoofed_package_name.empty()) {
        FILE* tmp = tmpfile();
        if (tmp) {
            std::string comm = g_spoofed_package_name.substr(0, 15) + "\n";
            fwrite(comm.c_str(), 1, comm.length(), tmp);
            fseek(tmp, 0, SEEK_SET);
            return tmp;
        }
    }

    // Spoof /proc/self/maps — guest paths rewritten to a stock-install
    // layout, host/engine lines dropped (shared with the open() path)
    if (is_proc_self_path(path) && strcmp(path, "/proc/self/maps") == 0 &&
        !g_spoofed_package_name.empty()) {
        std::string content = build_spoofed_maps();
        if (!content.empty()) {
            FILE* tmp = tmpfile();
            if (tmp) {
                fwrite(content.data(), 1, content.size(), tmp);
                fseek(tmp, 0, SEEK_SET);
                return tmp;
            }
        }
    }

    // Spoof /proc/self/status — real content, Name line replaced
    if (is_proc_self_path(path) && strcmp(path, "/proc/self/status") == 0 &&
        !g_spoofed_package_name.empty()) {
        std::string content = build_spoofed_status();
        if (!content.empty()) {
            FILE* tmp = tmpfile();
            if (tmp) {
                fwrite(content.data(), 1, content.size(), tmp);
                fseek(tmp, 0, SEEK_SET);
                return tmp;
            }
        }
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    if (!redirected.empty()) {
        LOGD("fopen: %s -> %s", path, actual_path);
    }

    return real_fopen(actual_path, mode);
}
