// 模块 seccomp/notify/notify_util（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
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

int sc_copy_remote_str(long tid, unsigned long addr, char* out, int cap) {
    out[0] = 0;
    if (!addr) return 0;
    if (sc_tid_is_own_thread(tid)) {
        const char* p = reinterpret_cast<const char*>(
            static_cast<uintptr_t>(addr));
        int n = 0;
        while (n < cap - 1 && p[n]) {
            out[n] = p[n];
            n++;
        }
        out[n] = 0;
        return n;
    }
    char mp[64];
    int l = 0;
    const int mcap = static_cast<int>(sizeof(mp));
    sc_app(mp, l, mcap, "/proc/");
    sc_app_dec(mp, l, mcap, tid);
    sc_app(mp, l, mcap, "/mem");
    mp[l] = 0;
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(mp), 0, 0);
    if (fd >= 0) {
        int n = 0;
        while (n < cap - 1) {
            char c = 0;
            long r = nv_seccomp_svc(67 /*pread64*/, fd,
                                    reinterpret_cast<long>(&c), 1,
                                    static_cast<long>(addr) + n);
            if (r != 1 || c == 0) break;
            out[n++] = c;
        }
        out[n] = 0;
        nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
        if (n > 0) return n;
    }
    // Fallback: the descendant is a fork of this process and made
    // itself undumpable, so its memory is unreadable — but its
    // static strings (checklists, path tables) were written before
    // the fork and are byte-identical at the same address in our
    // own address space. Read them via /proc/self/mem (fails
    // cleanly on unmapped addresses instead of faulting).
    long sfd = nv_seccomp_svc(__NR_openat, -100,
                              reinterpret_cast<long>("/proc/self/mem"),
                              0, 0);
    if (sfd < 0) return 0;
    int n = 0;
    while (n < cap - 1) {
        char c = 0;
        long r = nv_seccomp_svc(67 /*pread64*/, sfd,
                                reinterpret_cast<long>(&c), 1,
                                static_cast<long>(addr) + n);
        if (r != 1 || c == 0) break;
        out[n++] = c;
    }
    out[n] = 0;
    nv_seccomp_svc(__NR_close, sfd, 0, 0, 0);
    return n;
}

unsigned long sc_task_syscall_sp(unsigned tid) {
    char path[48];
    int n = 0;
    for (const char* p = "/proc/self/task/"; *p; p++) path[n++] = *p;
    char tmp[12];
    int tn = 0;
    unsigned t = tid;
    if (t == 0) tmp[tn++] = '0';
    while (t) { tmp[tn++] = static_cast<char>('0' + (t % 10)); t /= 10; }
    while (tn) path[n++] = tmp[--tn];
    for (const char* p = "/syscall"; *p; p++) path[n++] = *p;
    path[n] = 0;
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(path), 0, 0);
    if (fd < 0) return 0;
    char buf[256];
    long rd = nv_seccomp_svc(__NR_read, fd,
                              reinterpret_cast<long>(buf),
                              static_cast<long>(sizeof(buf) - 1), 0);
    nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
    if (rd <= 0) return 0;
    buf[rd] = 0;
    int tok = 0;
    unsigned long sp = 0;
    const char* p = buf;
    while (*p && tok < 8) {
        while (*p == ' ' || *p == '\n' || *p == '\t') p++;
        if (!*p) break;
        const char* s = p;
        while (*p && *p != ' ' && *p != '\n' && *p != '\t') p++;
        if (tok == 0) {
            long v = 0;
            for (const char* q = s; q < p; q++) {
                if (*q < '0' || *q > '9') return 0;
                v = v * 10 + (*q - '0');
            }
            if (v != 139) return 0;
        } else if (tok == 7) {
            unsigned long v = 0;
            const char* q = s;
            if (q + 1 < p && q[0] == '0' &&
                (q[1] == 'x' || q[1] == 'X')) q += 2;
            for (; q < p; q++) {
                v <<= 4;
                if (*q >= '0' && *q <= '9') v |=
                    static_cast<unsigned long>(*q - '0');
                else if (*q >= 'a' && *q <= 'f') v |=
                    static_cast<unsigned long>(*q - 'a' + 10);
                else if (*q >= 'A' && *q <= 'F') v |=
                    static_cast<unsigned long>(*q - 'A' + 10);
                else return 0;
            }
            sp = v;
        }
        tok++;
    }
    return sp;
}

void sc_sigreturn_guard(unsigned tid) {
    unsigned long sp = sc_task_syscall_sp(tid);
    if (!sp) return;
    volatile unsigned long* f0 =
        reinterpret_cast<volatile unsigned long*>(sp);
    volatile unsigned long* mp =
        reinterpret_cast<volatile unsigned long*>(sp + 168);
    volatile unsigned long* pp =
        reinterpret_cast<volatile unsigned long*>(sp + 560);
    unsigned long w0 = *f0;
    unsigned long signo = w0 & 0xffffffffUL;
    unsigned long mask = *mp;
    unsigned long mpc = *pp;
    bool ok = signo >= 1 && signo <= 64 && mpc != 0 && (mpc & 3) == 0;
    const unsigned long kFaultBits =
        (1UL << 10) | (1UL << 6) | (1UL << 3);
    static volatile int bad_logged = 0;
    if (!ok) {
        if (bad_logged < 8) {
            bad_logged++;
            sc_slogf("NS139 badframe tid=%u sp=0x%lx w0=0x%lx "
                     "m168=0x%lx pc560=0x%lx\n",
                     tid, sp, w0, mask, mpc);
        }
        return;
    }
    if (mask & kFaultBits) {
        sc_slogf("NS139 frame strip tid=%u signo=%lu mask=0x%lx\n",
                 tid, signo, mask);
        *mp = mask & ~kFaultBits;
    }
}

#endif  // __aarch64__
