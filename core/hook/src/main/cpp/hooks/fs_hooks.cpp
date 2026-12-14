// 模块 hooks/fs_hooks（T5 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "hooks_api.h"
#include "../state/native_state.h"
#include "../diag/diag_api.h"
#include "../path/path_api.h"
#include "../procspoof/procspoof_api.h"
#include "../log.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>

DIR* hooked_opendir(const char* path) {
    if (path != nullptr && strstr(path, "/proc") != nullptr) {
        static int logged = 0;
        if (logged < 20) {
            logged++;
            char who[128];
            diag_caller(__builtin_return_address(0), who, sizeof(who));
            LOGI("DIAG opendir %s by %s", path, who);
        }
    }
    if (real_opendir == nullptr) return nullptr;
    if (ns_observe_only(__builtin_return_address(0))) {
        return real_opendir(path);
    }
    // 目录列举也必须走重定向：否则应用列的是宿主目录，而文件写在沙箱
    std::string redirected = redirect_path(path);
    if (!redirected.empty()) {
        DIR* d = real_opendir(redirected.c_str());
        fs_note(&g_fs_opendir_stats, "opendir", path, redirected.c_str(),
                d == nullptr ? errno : 0);
        ns_trace_libc_call("opendir", -1, path, 0, d == nullptr ? -1 : 0,
                            d == nullptr ? errno : 0, __builtin_return_address(0));
        return d;
    }
    DIR* d0 = real_opendir(path);
    if (d0 == nullptr) fs_note(&g_fs_opendir_stats, "opendir", path, nullptr, errno);
    else g_fs_opendir_stats.total.fetch_add(1);
    ns_trace_libc_call("opendir", -1, path, 0, d0 == nullptr ? -1 : 0,
                        d0 == nullptr ? errno : 0, __builtin_return_address(0));
    return d0;
}

int hooked_mkdir(const char* path, mode_t mode) {
    if (real_mkdir == nullptr) { errno = ENOSYS; return -1; }
    if (ns_observe_only(__builtin_return_address(0))) {
        return real_mkdir(path, mode);
    }
    std::string redirected = redirect_path(path);
    if (!redirected.empty()) {
        int r = real_mkdir(redirected.c_str(), mode);
        fs_note(&g_fs_mkdir_stats, "mkdir", path, redirected.c_str(),
                r == 0 ? 0 : errno);
        return r;
    }
    int r0 = real_mkdir(path, mode);
    if (r0 == 0) g_fs_mkdir_stats.total.fetch_add(1);
    else fs_note(&g_fs_mkdir_stats, "mkdir", path, nullptr, errno);
    return r0;
}

int hooked_mkdirat(int dirfd, const char* path, mode_t mode) {
    if (real_mkdirat == nullptr) { errno = ENOSYS; return -1; }
    if (ns_observe_only(__builtin_return_address(0))) {
        return real_mkdirat(dirfd, path, mode);
    }
    if (path != nullptr && path[0] == '/') {
        std::string redirected = redirect_path(path);
        if (!redirected.empty()) {
            LOGD("mkdirat(abs): %s -> %s", path, redirected.c_str());
            return real_mkdirat(dirfd, redirected.c_str(), mode);
        }
    }
    return real_mkdirat(dirfd, path, mode);
}

int hooked_unlink(const char* path) {
    if (real_unlink == nullptr) { errno = ENOSYS; return -1; }
    if (ns_observe_only(__builtin_return_address(0))) {
        return real_unlink(path);
    }
    std::string redirected = redirect_path(path);
    if (!redirected.empty()) {
        int r = real_unlink(redirected.c_str());
        fs_note(&g_fs_unlink_stats, "unlink", path, redirected.c_str(),
                r == 0 ? 0 : errno);
        return r;
    }
    int r0 = real_unlink(path);
    if (r0 == 0) g_fs_unlink_stats.total.fetch_add(1);
    else fs_note(&g_fs_unlink_stats, "unlink", path, nullptr, errno);
    return r0;
}

int hooked_unlinkat(int dirfd, const char* path, int flags) {
    if (real_unlinkat == nullptr) { errno = ENOSYS; return -1; }
    if (ns_observe_only(__builtin_return_address(0))) {
        return real_unlinkat(dirfd, path, flags);
    }
    if (path != nullptr && path[0] == '/') {
        std::string redirected = redirect_path(path);
        if (!redirected.empty()) {
            LOGD("unlinkat(abs): %s -> %s", path, redirected.c_str());
            return real_unlinkat(dirfd, redirected.c_str(), flags);
        }
    }
    return real_unlinkat(dirfd, path, flags);
}

int hooked_rename(const char* oldpath, const char* newpath) {
    if (real_rename == nullptr) { errno = ENOSYS; return -1; }
    if (ns_observe_only(__builtin_return_address(0))) {
        return real_rename(oldpath, newpath);
    }
    std::string srcR = redirect_path(oldpath);
    std::string dstR = redirect_path(newpath);
    const char* src = srcR.empty() ? oldpath : srcR.c_str();
    const char* dst = dstR.empty() ? newpath : dstR.c_str();
    int r = real_rename(src, dst);
    bool hit = !srcR.empty() || !dstR.empty();
    fs_note(&g_fs_rename_stats, "rename", oldpath, hit ? dst : nullptr,
            r == 0 ? 0 : errno);
    return r;
}
