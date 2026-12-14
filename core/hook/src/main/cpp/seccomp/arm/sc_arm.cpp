// 模块 seccomp/arm/sc_arm（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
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

int sc_arm(const char* log_path) {
#if !defined(__aarch64__)
    (void)log_path;
    return -1;
#else
    std::lock_guard<std::mutex> arm_lock(g_sc_arm_mutex);
    if (g_sc_armed) return 0;
    g_sc_module_count = 0;
    dl_iterate_phdr(sc_phdr_cb, nullptr);

    // Capture the guest package for handler-side rewriting.
    {
        const std::string& pkg = g_spoofed_package_name;
        size_t n = pkg.size();
        if (n > 120) n = 120;
        memcpy(g_sc_guest_pkg, pkg.data(), n);
        g_sc_guest_pkg[n] = 0;
    }

    // Per-process log file: <log_path>-<pid>.log, so a dying stub's
    // evidence is not wiped by the next stub's arm.
    char eff_path[512];
    {
        int el = 0;
        const int ecap = static_cast<int>(sizeof(eff_path));
        sc_app(eff_path, el, ecap, log_path);
        sc_app(eff_path, el, ecap, "-");
        sc_app_dec(eff_path, el, ecap, getpid());
        sc_app(eff_path, el, ecap, ".log");
        eff_path[el] = 0;
    }

    int fd = open(eff_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    g_sc_log_fd = fd;
    if (fd >= 0) {
        char hdr[256];
        int len = 0;
        const int cap = static_cast<int>(sizeof(hdr));
        sc_app(hdr, len, cap, "SECCOMP-DIAG armed, modules=");
        sc_app_dec(hdr, len, cap, g_sc_module_count);
        sc_app(hdr, len, cap, " trampoline=0x");
        sc_app_hex(hdr, len, cap,
                   reinterpret_cast<uintptr_t>(&nv_seccomp_svc_point));
        sc_app(hdr, len, cap, "\n");
        hdr[len] = 0;
        ssize_t unused = write(fd, hdr, len);
        (void)unused;
        // Dump the module table once per arm so unattributed trap PCs
        // can be resolved offline against the same process's ranges.
        for (int i = 0; i < g_sc_module_count; i++) {
            char ml[512];
            int mlen = 0;
            const int mcap = static_cast<int>(sizeof(ml));
            sc_app(ml, mlen, mcap, "MOD 0x");
            sc_app_hex(ml, mlen, mcap, g_sc_modules[i].lo);
            sc_app(ml, mlen, mcap, "-0x");
            sc_app_hex(ml, mlen, mcap, g_sc_modules[i].hi);
            sc_app(ml, mlen, mcap, " ");
            sc_app(ml, mlen, mcap, g_sc_modules[i].name);
            sc_app(ml, mlen, mcap, "\n");
            ml[mlen] = 0;
            ssize_t u2 = write(fd, ml, mlen);
            (void)u2;
        }
    }

    {
        // Control flag: <log dir>/sc-empty-filter
        char flag[512];
        int fl = 0;
        const int fcap = static_cast<int>(sizeof(flag));
        const char* slash = nullptr;
        for (const char* p = log_path; *p; p++) {
            if (*p == '/') slash = p;
        }
        if (slash) {
            for (const char* p = log_path; p < slash; p++) {
                if (fl < fcap - 1) flag[fl++] = *p;
            }
        }
        sc_app(flag, fl, fcap, "/sc-empty-filter");
        flag[fl] = 0;
        int ffd = open(flag, O_RDONLY);
        if (ffd >= 0) {
            close(ffd);
            g_sc_empty_filter = true;
            if (g_sc_log_fd >= 0) {
                const char note[] = "MODE empty-filter (control)\n";
                ssize_t u = write(g_sc_log_fd, note, sizeof(note) - 1);
                (void)u;
            }
        }
    }
    {
        // Bisection flags: sc-lean (existence), sc-trapmask (2 hex).
        char flag2[512];
        const int fcap = static_cast<int>(sizeof(flag2));
        const char* slash = nullptr;
        for (const char* p = log_path; *p; p++) {
            if (*p == '/') slash = p;
        }
        const int dirlen = slash ? static_cast<int>(slash - log_path) : 0;
        auto sibling = [&](const char* leaf) -> const char* {
            int fl = 0;
            for (int i = 0; i < dirlen && fl < fcap - 24; i++)
                flag2[fl++] = log_path[i];
            sc_app(flag2, fl, fcap, leaf);
            flag2[fl] = 0;
            return flag2;
        };

        // v106: explicit kill switch for the whole seccomp diagnostic.
        // The existing launch harness can create this sibling flag for a
        // clean runtime comparison without changing Java state or clearing
        // the guest. Mark the process armed so a duplicate JNI call is a
        // harmless no-op after the diagnostic has been disabled.
        int disablefd = open(sibling("/sc-disable-seccomp-diag"), O_RDONLY);
        if (disablefd >= 0) {
            close(disablefd);
            g_sc_armed = 1;
            g_sc_mode = 3;
            if (g_sc_log_fd >= 0) {
                const char note[] = "MODE seccomp-disabled-v106\n";
                ssize_t u = write(g_sc_log_fd, note, sizeof(note) - 1);
                (void)u;
            }
            LOGI("seccomp-diag: disabled by sc-disable-seccomp-diag (v106)");
            return 0;
        }

        // v106 default: do not take over guest fault signals. The old
        // witness remains available as an explicit opt-in for experiments
        // that need its signal telemetry.
        int witnessfd = open(sibling("/sc-enable-fault-witness"), O_RDONLY);
        if (witnessfd >= 0) {
            close(witnessfd);
            g_sc_fault_witness = true;
        }
        int lfd = open(sibling("/sc-lean"), O_RDONLY);
        if (lfd >= 0) {
            close(lfd);
            g_sc_lean = true;
        }
        int rfd = open(sibling("/sc-maps-real"), O_RDONLY);
        if (rfd >= 0) {
            close(rfd);
            g_sc_maps_real = true;
        }
        int mfd = open(sibling("/sc-trapmask"), O_RDONLY);
        if (mfd >= 0) {
            char mb[8] = {0};
            ssize_t mn = read(mfd, mb, sizeof(mb) - 1);
            close(mfd);
            if (mn > 0) {
                unsigned v = 0;
                bool any = false;
                for (int i = 0; i < mn; i++) {
                    char c = mb[i];
                    int d = (c >= '0' && c <= '9') ? c - '0'
                            : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                            : (c >= 'A' && c <= 'F') ? c - 'A' + 10
                                                     : -1;
                    if (d < 0) break;
                    v = v * 16 + static_cast<unsigned>(d);
                    any = true;
                }
                if (any) g_sc_trap_mask = v & 0x7F;
            }
        }
        if (g_sc_empty_filter) g_sc_trap_mask = 0;
        // v89: arm the syscall-level mapping probe when the flag file
        // exists. Read here (before the MODE note and the filter
        // install below) so both see the same value.
        int yfd = open(sibling("/sc-mmap-syscall"), O_RDONLY);
        if (yfd >= 0) {
            close(yfd);
            g_v89_syscall = true;
        }
        // v90: arm the INIT 后 BSS probe when the flag file exists.
        // Same position as v89, so the MODE note below sees it.
        int bfd = open(sibling("/sc-bss-probe"), O_RDONLY);
        if (bfd >= 0) {
            close(bfd);
            g_v90_bss_probe = true;
        }
        // v91: arm the NOTIF pread + maps snapshot probe when the
        // flag file exists. Same position as v89/v90, so the MODE
        // note below sees it. The maps fd is opened HERE (before
        // the filter install below) because the supervisor thread's
        // own openat would trap once the filter is live. If the
        // open fails, the pread half still works; snapshots report
        // SNAP-UNAVAIL.
        int pfd = open(sibling("/sc-v91-probe"), O_RDONLY);
        if (pfd >= 0) {
            close(pfd);
            g_v91_probe = true;
            int mfd = open("/proc/self/maps", O_RDONLY);
            if (mfd >= 0) g_sc_maps_fd = mfd;
        }
        // v92: arm the combined pread + executable-mapping witness.
        int p92fd = open(sibling("/sc-v92-probe"), O_RDONLY);
        if (p92fd >= 0) {
            close(p92fd);
            g_v92_probe = true;
            int mfd = open("/proc/self/maps", O_RDONLY);
            if (mfd >= 0) g_sc_maps_fd = mfd;
        }
        if (g_sc_log_fd >= 0) {
            char note[96];
            int nl = 0;
            const int ncap = static_cast<int>(sizeof(note));
            sc_app(note, nl, ncap, "MODE lean=");
            sc_app_dec(note, nl, ncap, g_sc_lean ? 1 : 0);
            sc_app(note, nl, ncap, " trapmask=0x");
            sc_app_hex(note, nl, ncap, g_sc_trap_mask);
            sc_app(note, nl, ncap, " maps_real=");
            sc_app_dec(note, nl, ncap, g_sc_maps_real ? 1 : 0);
            sc_app(note, nl, ncap, " v89=");
            sc_app_dec(note, nl, ncap, g_v89_syscall ? 1 : 0);
            sc_app(note, nl, ncap, " v90b=");
            sc_app_dec(note, nl, ncap, g_v90_bss_probe ? 1 : 0);
            sc_app(note, nl, ncap, " v91=");
            sc_app_dec(note, nl, ncap, g_v91_probe ? 1 : 0);
            sc_app(note, nl, ncap, " v92=");
            sc_app_dec(note, nl, ncap, g_v92_probe ? 1 : 0);
            sc_app(note, nl, ncap, "\n");
            note[nl] = 0;
            ssize_t u = write(g_sc_log_fd, note, nl);
            (void)u;
        }
    }

    // v64: arm the synchronous-fault witness for the CM guest
    // (see segvw block above). Installed before the filter so the
    // handlers are in place long before any guest library loads.
    if (g_sc_fault_witness &&
        sc_streq(g_sc_guest_pkg,
                 "com.greenpoint.android.mc10086.activity")) {
        segvw_install();
    } else if (sc_streq(g_sc_guest_pkg,
                        "com.greenpoint.android.mc10086.activity")) {
        LOGI("seccomp-diag: guest fault witness disabled (v106)");
    }

    // The supervisor thread starts BEFORE any filter exists, so
    // its own creation cannot be trapped; it waits for the mode.
    g_sc_mode = 0;
    {
        pthread_t th;
        if (pthread_create(&th, nullptr, sc_supervisor_thread,
                           nullptr) == 0) {
            pthread_detach(th);
        }
    }
    const bool watch_signals = g_sc_fault_witness;
    long lfd = g_v92_probe ? sc_install_filter_ex_v92(true, watch_signals)
                           : g_v91_probe ? sc_install_filter_ex_v91(true, watch_signals)
                           : g_v89_syscall ? sc_install_filter_ex_v89(true, watch_signals)
                                           : sc_install_filter_ex(true, watch_signals);
    if (lfd < 0) {
        // Retry without TSYNC (covers the calling thread and all
        // threads created afterwards, which includes the guest's).
        lfd = g_v92_probe ? sc_install_filter_ex_v92(true, watch_signals, false)
                          : g_v91_probe ? sc_install_filter_ex_v91(true, watch_signals, false)
                          : g_v89_syscall
                          ? sc_install_filter_ex_v89(true, watch_signals, false)
                          : sc_install_filter_ex(true, watch_signals, false);
    }
    if (lfd >= 0) {
        g_sc_listener_fd = static_cast<int>(lfd);
        g_sc_armed = 1;
        g_sc_mode = 1;
        LOGI("seccomp-diag: armed (USER_NOTIF), log=%s modules=%d",
             log_path, g_sc_module_count);
        if (g_v89_syscall) {
            LOGI("seccomp-diag: v89 syscall probe armed");
        }
        if (g_v91_probe) {
            LOGI("seccomp-diag: v91 pread+snap probe armed");
        }
        if (g_v92_probe) {
            LOGI("seccomp-diag: v92 pread+maps+syscall probe armed");
        }
        return 0;
    }
    // Fallback: RET_TRAP + SIGSYS handler, WITHOUT the signal
    // numbers (trapping rt_sigprocmask kills newborn threads whose
    // start path restores the signal mask while SIGSYS is blocked).
    // v89 never arms in TRAP mode: the v89 builder is NOTIF-only by
    // design (v18: SIGSYS on hot syscalls can force-kill threads).
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sc_handle;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSYS, &sa, &g_sc_prev_action);
    if (sc_install_filter_ex(false, false) != 0) {
        g_sc_mode = 3;
        return -1;
    }
    g_sc_armed = 1;
    g_sc_mode = 2;
    LOGI("seccomp-diag: armed (TRAP fallback), log=%s modules=%d",
         log_path, g_sc_module_count);
    return 0;
#endif
}
