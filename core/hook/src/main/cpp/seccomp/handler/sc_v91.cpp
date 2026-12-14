// 模块 seccomp/handler/sc_v91（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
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

void sc_v91_record_fd(long fd, int lib) {
    int n = g_v91_fd_next.fetch_add(1, std::memory_order_relaxed);
    if (n >= 8) return;
    long long v = (static_cast<long long>(lib) << 40) |
                  (static_cast<unsigned>(fd) & 0xffffffffu);
    g_v91_fd_slots[n].store(v, std::memory_order_release);
}

int sc_v91_lookup_fd(long fd) {
    for (int i = 0; i < 8; i++) {
        long long v = g_v91_fd_slots[i].load(std::memory_order_acquire);
        if ((v & 0xffffffffLL) == (fd & 0xffffffffLL)) {
            return static_cast<int>((v >> 40) & 0x3);
        }
    }
    return 0;
}

bool sc_v91_contains(const char* p, const char* needle) {
    if (p == nullptr || needle == nullptr) return false;
    int nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0) return false;
    for (int i = 0; p[i]; i++) {
        int j = 0;
        while (j < nlen && p[i + j] && p[i + j] == needle[j]) j++;
        if (j == nlen) return true;
    }
    return false;
}

int sc_v91_lib_tag(const char* p) {
    if (sc_v91_contains(p, "libDexHelper.so")) return 1;
    if (sc_v91_contains(p, "libdexjni.so")) return 2;
    return 0;
}

void sc_v91_snapshot(const char* lib) {
    const char* tag = g_v92_probe ? "V92 SNAP" : "SNAP";
    if (g_sc_maps_fd < 0) {
        sc_slogf("%s-UNAVAIL lib=%s\n", tag, lib);
        return;
    }
    pthread_mutex_lock(&g_v91_snap_mu);
    if (lseek(g_sc_maps_fd, 0, SEEK_SET) < 0) {
        pthread_mutex_unlock(&g_v91_snap_mu);
        sc_slogf("%s-UNAVAIL lib=%s\n", tag, lib);
        return;
    }
    char chunk[8192];
    char line[512];
    int llen = 0;
    int regions = 0;
    bool capped = false;
    ssize_t r;
    while ((r = read(g_sc_maps_fd, chunk, sizeof(chunk))) > 0) {
        for (ssize_t i = 0; i < r; i++) {
            char c = chunk[i];
            if (c == '\n') {
                line[llen] = 0;
                llen = 0;
                mapsline::Parsed mp;
                if (mapsline::parse(line, &mp) && mapsline::is_exec(mp)) {
                    const char* pn = mp.pathname;
                    bool anon = mapsline::is_anon(mp);
                    bool dexvmp = sc_v91_contains(pn, "dexvmp");
                    if (anon || dexvmp) {
                        if (regions < 64) {
                            sc_slogf("%s 0x%lx-0x%lx %s %lu %s\n", tag,
                                     mp.start, mp.end, mp.perms, mp.end - mp.start,
                                     dexvmp ? "dexvmp" : "anon");
                        } else {
                            capped = true;
                        }
                        regions++;
                    }
                }
            } else if (llen < static_cast<int>(sizeof(line)) - 1) {
                line[llen++] = c;
            }
        }
    }
    if (capped) sc_slogf("%s-CAP lib=%s\n", tag, lib);
    sc_slogf("%s-DONE lib=%s regions=%d\n", tag, lib, regions);
    pthread_mutex_unlock(&g_v91_snap_mu);
}

#endif  // __aarch64__
