// 模块 seccomp/handler/sc_serve_maps（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
#include "../seccomp_internal.h"
#include "../seccomp_api.h"
#include "../../log.h"
#include "../../diag/diag_api.h"
#include "../../hooks/hooks_api.h"
#include "../../path/path_api.h"
#include "../../procspoof/procspoof_api.h"
#include "../../core/path/path_rules.h"
#include "../../core/path/path_spoof.h"
#include "../../core/proc/maps_line.h"
#include "../../core/proc/proc_spoof.h"
#include "../../core/lib/lib_filter.h"

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdarg>
#include <string>
#include <atomic>
#include <mutex>
#include <time.h>
#include <dlfcn.h>
#include <link.h>
#include <elf.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <dirent.h>
#include <pthread.h>
#include <setjmp.h>
#include <limits.h>
#include <ucontext.h>

#if defined(__aarch64__)

const int kScMapsCap = 768 * 1024;

bool sc_path_is_maps(const char* p) {
    if (sc_streq(p, "/proc/self/maps")) return true;
    if (p[0] == '/' && p[1] == 'p' && p[2] == 'r' && p[3] == 'o' &&
        p[4] == 'c' && p[5] == '/' && p[6] >= '0' && p[6] <= '9') {
        int i = 6;
        while (p[i] >= '0' && p[i] <= '9') i++;
        return sc_streq(p + i, "/maps");
    }
    return false;
}

long sc_serve_maps(long oflags) {
    if ((oflags & 3) != 0) return -1;  // O_RDONLY only
    while (__sync_lock_test_and_set(&g_sc_maps_lock, 1)) {
    }
    static const char kSelfMaps[] = "/proc/self/maps";
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(kSelfMaps), 0, 0);
    if (fd < 0) {
        __sync_lock_release(&g_sc_maps_lock);
        return -1;
    }
    long total = 0;
    while (total < kScMapsCap) {
        long n = nv_seccomp_svc(__NR_read, fd,
                                reinterpret_cast<long>(g_sc_maps_raw + total),
                                kScMapsCap - total, 0);
        if (n < 0) { total = -1; break; }
        if (n == 0) break;
        total += n;
    }
    nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
    if (total <= 0 || total >= kScMapsCap) {
        __sync_lock_release(&g_sc_maps_lock);
        return -1;
    }
    static const char* kHidden[] = {"nextvm", "lsplant", "dobby", "bhook",
                                    "xhook", "substrate", "xposed"};
    long olen = 0;
    long pos = 0;
    while (pos < total) {
        long eol = pos;
        while (eol < total && g_sc_maps_raw[eol] != '\n') eol++;
        if (eol < total) eol++;  // include newline
        // Locate the pathname: first '/' after the inode column —
        // approximated by the first '/' in the line (the address and
        // perms fields contain none).
        long ps = -1;
        for (long i = pos; i < eol; i++) {
            if (g_sc_maps_raw[i] == '/') { ps = i; break; }
        }
        bool drop = false;
        char rw[512];
        int rlen = -1;
        long path_len = 0;
        if (ps >= 0) {
            path_len = eol - ps;
            if (path_len > 0 && g_sc_maps_raw[eol - 1] == '\n') path_len--;
            if (path_len > 500) path_len = 0;  // leave unrewritten
            if (path_len > 0) {
                char pbuf[512];
                for (long i = 0; i < path_len; i++) pbuf[i] = g_sc_maps_raw[ps + i];
                pbuf[path_len] = 0;
                if (sc_strstr(pbuf, "/files/virtual/apks/") ||
                    sc_strstr(pbuf, "/files/virtual/data/")) {
                    rlen = sc_rewrite_fd_target(pbuf, rw, 500);
                } else {
                    for (int k = 0; k < 7; k++) {
                        if (sc_strstr(pbuf, kHidden[k])) { drop = true; break; }
                    }
                }
            }
        }
        if (!drop) {
            long head = (ps >= 0) ? (ps - pos) : (eol - pos);
            if (olen + head + (rlen > 0 ? rlen : 0) + 2 >= kScMapsCap) {
                __sync_lock_release(&g_sc_maps_lock);
                return -1;
            }
            for (long i = 0; i < head; i++) g_sc_maps_out[olen++] = g_sc_maps_raw[pos + i];
            if (ps >= 0 && rlen > 0) {
                for (int i = 0; i < rlen; i++) g_sc_maps_out[olen++] = rw[i];
                g_sc_maps_out[olen++] = '\n';
            } else if (ps >= 0) {
                for (long i = ps; i < eol; i++) g_sc_maps_out[olen++] = g_sc_maps_raw[i];
            }
        }
        pos = eol;
    }
    long mfd = nv_seccomp_svc(__NR_memfd_create,
                              reinterpret_cast<long>("jit-cache"),
                              (oflags & 02000000) ? 1 : 0, 0, 0);
    if (mfd < 0) {
        __sync_lock_release(&g_sc_maps_lock);
        return -1;
    }
    long written = 0;
    bool ok = true;
    while (written < olen) {
        long n = nv_seccomp_svc(__NR_write, mfd,
                                reinterpret_cast<long>(g_sc_maps_out + written),
                                olen - written, 0);
        if (n <= 0) { ok = false; break; }
        written += n;
    }
    if (ok) nv_seccomp_svc(__NR_lseek, mfd, 0, 0, 0);
    if (!ok) {
        nv_seccomp_svc(__NR_close, mfd, 0, 0, 0);
        __sync_lock_release(&g_sc_maps_lock);
        return -1;
    }
    __sync_lock_release(&g_sc_maps_lock);
    return mfd;
}

bool sc_redirect_shell_lib(const char* path, char* out, int cap) {
    if (path == nullptr || cap < 2) return false;
    if (!sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity")) {
        return false;
    }
    // Cheap shape check before paying for a maps scan: the
    // synthetic lib path this guest's maps lines rewrite to.
    if (!sc_strstr(path, "/data/app/~~VmK8x2==/") ||
        (!sc_strstr(path, "/lib/arm64/libDexHelper.so") &&
         !sc_strstr(path, "/lib/arm64/libdexjni.so"))) {
        return false;
    }
    while (__sync_lock_test_and_set(&g_sc_maps_lock, 1)) {
    }
    static const char kSelfMaps[] = "/proc/self/maps";
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(kSelfMaps), 0, 0);
    if (fd < 0) {
        __sync_lock_release(&g_sc_maps_lock);
        return false;
    }
    long total = 0;
    while (total < kScMapsCap) {
        long n = nv_seccomp_svc(__NR_read, fd,
                                reinterpret_cast<long>(
                                    g_sc_maps_raw + total),
                                kScMapsCap - total, 0);
        if (n < 0) { total = -1; break; }
        if (n == 0) break;
        total += n;
    }
    nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
    bool hit = false;
    if (total > 0 && total < kScMapsCap) {
        long pos = 0;
        while (pos < total && !hit) {
            long eol = pos;
            while (eol < total && g_sc_maps_raw[eol] != '\n') eol++;
            if (eol < total) eol++;
            long ps = -1;
            for (long i = pos; i < eol; i++) {
                if (g_sc_maps_raw[i] == '/') { ps = i; break; }
            }
            if (ps >= 0) {
                long path_len = eol - ps;
                if (path_len > 0 &&
                    g_sc_maps_raw[eol - 1] == '\n') path_len--;
                if (path_len > 0 && path_len < 500) {
                    char pbuf[512];
                    for (long i = 0; i < path_len; i++) {
                        pbuf[i] = g_sc_maps_raw[ps + i];
                    }
                    pbuf[path_len] = 0;
                    if (sc_strstr(pbuf, "/files/virtual/data/") &&
                        (sc_strstr(pbuf, "/lib/libDexHelper.so") ||
                         sc_strstr(pbuf, "/lib/libdexjni.so"))) {
                        char rw[512];
                        int rlen = sc_rewrite_fd_target(pbuf, rw,
                                                         500);
                        if (rlen > 0 && sc_streq(rw, path)) {
                            long n = path_len;
                            if (n >= cap) n = cap - 1;
                            for (long i = 0; i < n; i++) {
                                out[i] = pbuf[i];
                            }
                            out[n] = 0;
                            hit = true;
                        }
                    }
                }
            }
            pos = eol;
        }
    }
    __sync_lock_release(&g_sc_maps_lock);
    return hit;
}

int sc_rewrite_fd_target(const char* in, char* out, int cap) {
    if (g_sc_guest_pkg[0] == 0) return -1;
    char core[512];
    int clen = 0;
    while (in[clen] && clen < 500) { core[clen] = in[clen]; clen++; }
    core[clen] = 0;
    bool deleted = false;
    // 长度来自 core/path_spoof.h 的常量：历史上这里手写成 11（实际 10 字符），剥离永不生效。
    constexpr int kDel = static_cast<int>(nextvm::spoof::kDeletedSuffixLen);
    if (clen >= kDel && sc_streq(core + clen - kDel, nextvm::spoof::kDeletedSuffix)) {
        core[clen - kDel] = 0;
        clen -= kDel;
        deleted = true;
    }
    int olen = 0;
    auto emit = [&](const char* s) {
        while (*s && olen < cap - 12) out[olen++] = *s++;
    };
    auto emit_synth_apk = [&]() {
        emit("/data/app/~~VmK8x2==/");
        emit(g_sc_guest_pkg);
        emit("-VmK8x2==/base.apk");
    };
    const char* apks_marker = sc_strstr(core, "/files/virtual/apks/");
    const char* data_marker = sc_strstr(core, "/files/virtual/data/");
    if (apks_marker && clen >= 4 && sc_streq(core + clen - 4, ".apk")) {
        const char* fname = core + clen;
        while (fname > core && fname[-1] != '/') fname--;
        const char* usplit = sc_strstr(fname, "_split_");
        const char* split = usplit ? sc_strstr(fname, "split_") : nullptr;
        if (split) {
            emit("/data/app/~~VmK8x2==/");
            emit(g_sc_guest_pkg);
            emit("-VmK8x2==/");
            emit(split);
        } else {
            emit_synth_apk();
        }
    } else if (data_marker) {
        const char* rest = data_marker + 20;  // strlen("/files/virtual/data/")
        while (*rest && *rest != '/') rest++;
        if (*rest == '/') rest++;
        if (!*rest) return -1;
        if (rest[0] == 'l' && rest[1] == 'i' && rest[2] == 'b' && rest[3] == '/') {
            const char* b = rest + 4;
            const char* p = b;
            while (*p) { if (*p == '/') b = p + 1; p++; }
            emit("/data/app/~~VmK8x2==/");
            emit(g_sc_guest_pkg);
            emit("-VmK8x2==/lib/arm64/");
            emit(b);
        } else {
            emit("/data/data/");
            emit(g_sc_guest_pkg);
            emit("/");
            emit(rest);
        }
    } else if (sc_strstr(core, "nextvm")) {
        emit_synth_apk();
    } else {
        return -1;
    }
    if (deleted) emit(nextvm::spoof::kDeletedSuffix);
    out[olen] = 0;
    return olen;
}

#endif  // __aarch64__
