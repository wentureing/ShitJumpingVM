// 模块 hooks/proc_hooks（T5 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "hooks_api.h"
#include "../state/native_state.h"
#include "../diag/diag_api.h"
#include "../path/path_api.h"
#include "../procspoof/procspoof_api.h"
#include "../log.h"

#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <pthread.h>

long hooked_ptrace(int request, ...) {
    va_list ap;
    va_start(ap, request);
    pid_t pid = va_arg(ap, pid_t);
    void* addr = va_arg(ap, void*);
    void* data = va_arg(ap, void*);
    va_end(ap);
    static int logged = 0;
    if (logged < 30) {
        logged++;
        char who[128];
        diag_caller(__builtin_return_address(0), who, sizeof(who));
        LOGI("DIAG ptrace req=%d pid=%d addr=%p data=%p by %s",
             request, (int)pid, addr, data, who);
    }
    if (real_ptrace) return real_ptrace(request, pid, addr, data);
    errno = ENOSYS;
    return -1;
}

long hooked_syscall(long number, ...) {
    va_list ap;
    va_start(ap, number);
    long a1 = va_arg(ap, long);
    long a2 = va_arg(ap, long);
    long a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long);
    long a6 = va_arg(ap, long);
    va_end(ap);

    NvTidSlot* guard = nv_tid_acquire(g_tid_slots);
    if (guard) {
        // aarch64 numbers of interest: faccessat=48, openat=56, close=57,
        // getdents64=61, read=63, pread64=67, readlinkat=78,
        // newfstatat=79, ptrace=117, kill=129, tgkill=131, clone=220
        bool interesting = number == 48 || number == 56 || number == 57 ||
                           number == 61 || number == 63 || number == 67 ||
                           number == 78 || number == 79 || number == 117 ||
                           number == 129 || number == 131 || number == 220;
        static int logged_int = 0, logged_other = 0;
        if ((interesting && logged_int < 40) || (!interesting && logged_other < 10)) {
            if (interesting) logged_int++; else logged_other++;
            char who[128];
            diag_caller(__builtin_return_address(0), who, sizeof(who));
            if (number == 56 && a2 != 0) {
                LOGI("DIAG syscall openat dirfd=%ld path=%s by %s",
                     a1, (const char*)a2, who);
            } else {
                LOGI("DIAG syscall nr=%ld a1=%ld a2=%ld a3=%ld by %s",
                     number, a1, a2, a3, who);
            }
        }
        nv_tid_release(guard);
    }
    if (real_syscall) return real_syscall(number, a1, a2, a3, a4, a5, a6);
    errno = ENOSYS;
    return -1;
}

pid_t hooked_fork() {
    static int logged = 0;
    bool log_it = logged < 10;
    if (log_it) {
        logged++;
        char who[128];
        diag_caller(__builtin_return_address(0), who, sizeof(who));
        LOGI("DIAG fork called by %s (in pid %d)", who, (int)getpid());
    }
    pid_t r = real_fork ? real_fork() : -1;
    if (log_it) LOGI("DIAG fork returned %d in pid %d", (int)r, (int)getpid());
    return r;
}

void* hooked_mmap(void* addr, size_t length, int prot, int flags,
                         int fd, off_t offset) {
    if (g_v87_window_open.load(std::memory_order_relaxed) &&
        (g_v87_probe_all ||
         g_spoofed_package_name ==
             "com.greenpoint.android.mc10086.activity") &&
        fd == -1 && (flags & MAP_ANONYMOUS) != 0 &&
        (prot & PROT_EXEC) != 0 &&
        length >= (size_t)(512 << 10) && length <= (size_t)(1024 << 10)) {
        int n = g_v87_mmap_logged.fetch_add(1, std::memory_order_relaxed);
        if (n < 512) {
            LOGI("V87 MMAP addr=%p len=%zu prot=0x%x flags=0x%x fd=%d",
                 addr, length, prot, flags, fd);
        }
    }
    if (real_mmap) return real_mmap(addr, length, prot, flags, fd, offset);
    return nullptr;
}

int hooked_mprotect(void* addr, size_t length, int prot) {
    if (g_v89_syscall &&
        g_v89_window_open.load(std::memory_order_relaxed) &&
        (g_v87_probe_all ||
         g_spoofed_package_name ==
             "com.greenpoint.android.mc10086.activity")) {
        long n = g_v89g_mprotect_logged.fetch_add(1, std::memory_order_relaxed);
        if (n < 4096) {
            LOGI("V89G MPROTECT addr=%p len=%zu prot=0x%x", addr, length, prot);
        } else if (n == 4096) {
            LOGI("V89G CAP");
        }
    }
    if (real_mprotect) return real_mprotect(addr, length, prot);
    return -1;
}

NvTidSlot* nv_tid_acquire(NvTidSlot* table) {
    // v74: do NOT call libc gettid() here. On Android 17 bionic,
    // gettid()'s slow path (taken whenever the calling thread's
    // TLS tid cache is cold — e.g. payload code running on a
    // hand-rolled stack/TLS) is `mov w0, #__NR_gettid; bl
    // syscall@plt`, and the syscall symbol is GOT-hooked to
    // hooked_syscall: acquire -> gettid -> syscall -> hooked_syscall
    // -> acquire ... recursed until the stack guard page
    // (launches 95/96: main thread wedged before StartPage,
    // fault x0=0xb2 at hooked_syscall+0x20). The exempt trampoline
    // issues the svc directly: no PLT, no libc, no recursion.
    // (The trampoline exists only on aarch64; the 32-bit build
    // keeps the libc call — the supervisor path is arm64-only.)
#if defined(__aarch64__)
    pid_t t = static_cast<pid_t>(
        nv_seccomp_svc(__NR_gettid, 0, 0, 0, 0));
#else
    pid_t t = gettid();
#endif
    NvTidSlot& s = table[t & 255];
    if (s.tid != t) {
        if (s.tid != 0) return nullptr;  // slot owned by a live tid
        s.tid = t;
    }
    if (s.depth > 0) return nullptr;    // re-entry: skip, no leak
    s.depth = 1;
    return &s;
}

void nv_tid_release(NvTidSlot* s) {
    if (s) s->depth = 0;
}
