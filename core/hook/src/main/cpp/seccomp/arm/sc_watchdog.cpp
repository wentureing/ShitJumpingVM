// 模块 seccomp/arm/sc_watchdog（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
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

void sc_refresh_modules() {
#if defined(__aarch64__)
    if (!g_sc_armed) return;
    g_sc_module_count = 0;
    dl_iterate_phdr(sc_phdr_cb, nullptr);
#endif
}

#if defined(__aarch64__)

void sc_watchdog_threads() {
    static const char kTask[] = "/proc/self/task";
    long dfd = nv_seccomp_svc(__NR_openat, -100,
                              reinterpret_cast<long>(kTask),
                              0200000 /*O_DIRECTORY*/, 0);
    if (dfd < 0) return;
    char dbuf[4096];
    long n = nv_seccomp_svc(61 /*getdents64*/, dfd,
                            reinterpret_cast<long>(dbuf),
                            sizeof(dbuf), 0);
    nv_seccomp_svc(__NR_close, dfd, 0, 0, 0);
    if (n <= 0) return;
    long self = nv_seccomp_svc(__NR_getpid, 0, 0, 0, 0);
    long off = 0;
    while (off < n) {
        // linux_dirent64: ino(8) off(8) reclen(2) type(1) name[]
        unsigned short reclen =
            static_cast<unsigned short>(dbuf[off + 16]) |
            (static_cast<unsigned short>(dbuf[off + 17]) << 8);
        if (reclen == 0) break;
        const char* name = dbuf + off + 19;
        long tid = 0;
        bool numeric = name[0] >= '0' && name[0] <= '9';
        if (numeric) {
            for (int i = 0; name[i] >= '0' && name[i] <= '9'; i++)
                tid = tid * 10 + (name[i] - '0');
        }
        off += reclen;
        if (!numeric || tid == 0 || tid == self) continue;
        char path[96];
        int pl = 0;
        const int pcap = static_cast<int>(sizeof(path));
        sc_app(path, pl, pcap, "/proc/self/task/");
        sc_app_dec(path, pl, pcap, tid);
        sc_app(path, pl, pcap, "/status");
        path[pl] = 0;
        long fd = nv_seccomp_svc(__NR_openat, -100,
                                 reinterpret_cast<long>(path), 0, 0);
        if (fd < 0) continue;
        char sbuf[3072];
        long sn = nv_seccomp_svc(__NR_read, fd,
                                 reinterpret_cast<long>(sbuf),
                                 sizeof(sbuf) - 1, 0);
        nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
        if (sn <= 0) continue;
        sbuf[sn] = 0;
        const char* bp = sc_strstr(sbuf, "SigBlk:");
        if (!bp) continue;
        bp += 7;
        while (*bp == '\t' || *bp == ' ') bp++;
        long v = 0;
        bool any = false;
        while ((*bp >= '0' && *bp <= '9') || (*bp >= 'a' && *bp <= 'f')) {
            v = v * 16 + (*bp <= '9' ? *bp - '0' : *bp - 'a' + 10);
            bp++;
            any = true;
        }
        if (!any) continue;
        int blocked = static_cast<int>((v >> 30) & 1);
        ScTidState* st = nullptr;
        for (int i = 0; i < 256; i++) {
            if (g_sc_tid_states[i].tid == tid) { st = &g_sc_tid_states[i]; break; }
            if (g_sc_tid_states[i].tid == 0) {
                g_sc_tid_states[i].tid = tid;
                st = &g_sc_tid_states[i];
                break;
            }
        }
        if (!st) continue;
        if (blocked) {
            st->blocked_streak++;
            if (st->blocked_streak >= 2 && !st->logged && g_sc_log_fd >= 0) {
                st->logged = 1;
                char comm[64];
                int cl = 0;
                const int ccap = static_cast<int>(sizeof(comm));
                sc_app(comm, cl, ccap, "/proc/self/task/");
                sc_app_dec(comm, cl, ccap, tid);
                sc_app(comm, cl, ccap, "/comm");
                comm[cl] = 0;
                char cname[64];
                cname[0] = 0;
                long cfd = nv_seccomp_svc(__NR_openat, -100,
                                          reinterpret_cast<long>(comm), 0, 0);
                if (cfd >= 0) {
                    long cn = nv_seccomp_svc(__NR_read, cfd,
                                              reinterpret_cast<long>(cname),
                                              sizeof(cname) - 1, 0);
                    nv_seccomp_svc(__NR_close, cfd, 0, 0, 0);
                    if (cn > 0) {
                        if (cname[cn - 1] == '\n') cn--;
                        cname[cn] = 0;
                    }
                }
                char line[192];
                int l = snprintf(line, sizeof(line),
                                 "WD2 tid=%ld comm=%s blk31=1 streak=%d\n",
                                 tid, cname, st->blocked_streak);
                if (l > 0) {
                    ssize_t u = write(g_sc_log_fd, line, l);
                    (void)u;
                }
            }
        } else {
            st->blocked_streak = 0;
        }
    }
}

void* sc_watchdog_main(void*) {
    char buf[4096];
    long prev_blk = -2, prev_cgt = -2, prev_filters = -2;
    static const char kStatus[] = "/proc/self/status";
    for (int iter = 0; iter < 4000 && g_sc_armed; iter++) {
        sc_watchdog_threads();
        long fd = nv_seccomp_svc(__NR_openat, -100,
                                 reinterpret_cast<long>(kStatus), 0, 0);
        if (fd >= 0) {
            long n = nv_seccomp_svc(__NR_read, fd,
                                     reinterpret_cast<long>(buf),
                                     sizeof(buf) - 1, 0);
            nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
            if (n > 0) {
                buf[n] = 0;
                auto hexfield = [&buf](const char* name) -> long {
                    const char* p = sc_strstr(buf, name);
                    if (!p) return -1;
                    p += strlen(name);
                    while (*p == '\t' || *p == ' ') p++;
                    long v = 0;
                    bool any = false;
                    while ((*p >= '0' && *p <= '9') ||
                           (*p >= 'a' && *p <= 'f')) {
                        v = v * 16 + (*p <= '9' ? *p - '0' : *p - 'a' + 10);
                        p++;
                        any = true;
                    }
                    return any ? v : -1;
                };
                long blk = hexfield("SigBlk:");
                long cgt = hexfield("SigCgt:");
                long filters = -1;
                const char* fp = sc_strstr(buf, "Seccomp_filters:");
                if (fp) {
                    fp += 16;
                    while (*fp == '\t' || *fp == ' ') fp++;
                    long v = 0;
                    bool any = false;
                    while (*fp >= '0' && *fp <= '9') {
                        v = v * 10 + (*fp - '0');
                        fp++;
                        any = true;
                    }
                    filters = any ? v : -1;
                }
                long blk31 = (blk >= 0) ? ((blk >> 30) & 1) : -1;
                long cgt31 = (cgt >= 0) ? ((cgt >> 30) & 1) : -1;
                if (blk31 != prev_blk || cgt31 != prev_cgt ||
                    filters != prev_filters) {
                    prev_blk = blk31;
                    prev_cgt = cgt31;
                    prev_filters = filters;
                    if (g_sc_log_fd >= 0) {
                        char line[160];
                        int l = snprintf(line, sizeof(line),
                                         "WD blk31=%ld cgt31=%ld filters=%ld iter=%d\n",
                                         blk31, cgt31, filters, iter);
                        if (l > 0) {
                            ssize_t u = write(g_sc_log_fd, line, l);
                            (void)u;
                        }
                    }
                }
            }
        }
        usleep(5000);
    }
    return nullptr;
}

#endif  // __aarch64__
