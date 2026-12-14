// 模块 seccomp/handler/sc_handle（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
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

void sc_handle(int sig, siginfo_t* info, void* uctx) {
    if (g_sc_lean && info->si_code == SYS_SECCOMP) {
        ucontext_t* uc = static_cast<ucontext_t*>(uctx);
        long r = nv_seccomp_svc(info->si_syscall,
                                uc->uc_mcontext.regs[0],
                                uc->uc_mcontext.regs[1],
                                uc->uc_mcontext.regs[2],
                                uc->uc_mcontext.regs[3]);
        uc->uc_mcontext.regs[0] = r;
        uc->uc_mcontext.pc =
            reinterpret_cast<uintptr_t>(info->si_call_addr) + 4;
        return;
    }
    // Debug probe: prove the handler runs and record what arrived,
    // before any branching. Bounded; written unconditionally so traps
    // on other threads cannot hide behind the reentrancy flag.
    if (g_sc_log_fd >= 0) {
        static volatile long probe_count = 0;
        if (probe_count < 100000) {
            probe_count++;
            char pb[160];
            int plen = 0;
            const int pcap = static_cast<int>(sizeof(pb));
            sc_app(pb, plen, pcap, "H code=");
            sc_app_dec(pb, plen, pcap, info->si_code);
            sc_app(pb, plen, pcap, " nr=");
            sc_app_dec(pb, plen, pcap, info->si_syscall);
            sc_app(pb, plen, pcap, " pc=0x");
            sc_app_hex(pb, plen, pcap,
                       reinterpret_cast<uintptr_t>(info->si_call_addr));
            sc_app(pb, plen, pcap, "\n");
            pb[plen] = 0;
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(pb), plen, 0);
        }
    }
    if (info->si_code != SYS_SECCOMP || !sc_is_trapped_nr(info->si_syscall)) {
        // Foreign SIGSYS (e.g. a self-sent tgkill): mark it before chaining.
        if (g_sc_log_fd >= 0) {
            char xb[160];
            int xl = 0;
            const int xcap = static_cast<int>(sizeof(xb));
            sc_app(xb, xl, xcap, "X code=");
            sc_app_dec(xb, xl, xcap, info->si_code);
            sc_app(xb, xl, xcap, " nr=");
            sc_app_dec(xb, xl, xcap, info->si_syscall);
            sc_app(xb, xl, xcap, " pc=0x");
            sc_app_hex(xb, xl, xcap,
                       reinterpret_cast<uintptr_t>(info->si_call_addr));
            sc_app(xb, xl, xcap, "\n");
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(xb), xl, 0);
        }
        // Not one of ours: chain to the previous disposition.
        if ((g_sc_prev_action.sa_flags & SA_SIGINFO) && g_sc_prev_action.sa_sigaction) {
            g_sc_prev_action.sa_sigaction(sig, info, uctx);
            return;
        }
        if (g_sc_prev_action.sa_handler == SIG_IGN) return;
        if (g_sc_prev_action.sa_handler &&
            g_sc_prev_action.sa_handler != SIG_DFL) {
            g_sc_prev_action.sa_handler(sig);
            return;
        }
        sigaction(SIGSYS, &g_sc_prev_action, nullptr);
        raise(sig);
        return;
    }

    ucontext_t* uc = static_cast<ucontext_t*>(uctx);
    long nr = info->si_syscall;
    long a0 = uc->uc_mcontext.regs[0];
    long a1 = uc->uc_mcontext.regs[1];
    long a2 = uc->uc_mcontext.regs[2];
    long a3 = uc->uc_mcontext.regs[3];

    // Signal-channel syscalls: the only way to weaponize SIGSYS
    // against this filter (block it, reset its disposition, or send
    // it directly). Log every call; neutralize the SIGSYS cases.
    if (nr == 130 || nr == 131 || nr == 134 || nr == 135) {
        uintptr_t pc = reinterpret_cast<uintptr_t>(info->si_call_addr);
        const ScModule* mod = sc_find(pc);
        if (g_sc_log_fd >= 0) {
            static volatile long sig_logged = 0;
            if (sig_logged < 512) {
                sig_logged++;
                char sb[256];
                int sl = 0;
                const int scap = static_cast<int>(sizeof(sb));
                sc_app(sb, sl, scap, "S nr=");
                sc_app_dec(sb, sl, scap, nr);
                sc_app(sb, sl, scap, " a0=");
                sc_app_dec(sb, sl, scap, a0);
                sc_app(sb, sl, scap, " a1=0x");
                sc_app_hex(sb, sl, scap, static_cast<uintptr_t>(a1));
                if (nr == 135 && a1) {
                    sc_app(sb, sl, scap, " set=0x");
                    sc_app_hex(sb, sl, scap,
                               static_cast<uintptr_t>(
                                   *reinterpret_cast<unsigned long*>(a1)));
                }
                sc_app(sb, sl, scap, " a2=");
                sc_app_dec(sb, sl, scap, a2);
                sc_app(sb, sl, scap, " by=");
                sc_app(sb, sl, scap, mod ? mod->name : "?");
                sc_app(sb, sl, scap, "\n");
                sb[sl] = 0;
                nv_seccomp_svc(__NR_write, g_sc_log_fd,
                               reinterpret_cast<long>(sb), sl, 0);
            }
        }
        long ret = 0;
        if (nr == 135) {  // rt_sigprocmask
            if (a1 && (a0 == 0 || a0 == 2)) {  // BLOCK / SETMASK
                unsigned long m =
                    *reinterpret_cast<unsigned long*>(a1) &
                    ~(1UL << 30);
                // v65 mask guard (CM guest): also strip the
                // synchronous-fault signal bits (SEGV/BUS/ILL) from
                // the local copy, same rationale as the NOTIF path:
                // a fault under a blocked mask is force-killed
                // with no handler run and no tombstone.
                if (sc_streq(g_sc_guest_pkg,
                             "com.greenpoint.android.mc10086.activity")) {
                    m &= ~((1UL << 10) | (1UL << 6) | (1UL << 3));
                }
                ret = nv_seccomp_svc(nr, a0,
                                     reinterpret_cast<long>(&m), a2, a3);
            } else {
                ret = nv_seccomp_svc(nr, a0, a1, a2, a3);
            }
        } else if (nr == 134) {  // rt_sigaction
            if (a0 == 31 && a1 != 0) {
                // Refuse SIGSYS disposition changes; fake the old
                // action as this handler and report success.
                if (a2) {
                    unsigned long* o =
                        reinterpret_cast<unsigned long*>(a2);
                    o[0] = reinterpret_cast<unsigned long>(
                        reinterpret_cast<void*>(&sc_handle));
                    o[1] = 4;  // SA_SIGINFO
                    o[2] = 0;
                    o[3] = 0;
                }
                ret = 0;
            } else {
                ret = nv_seccomp_svc(nr, a0, a1, a2, a3);
            }
        } else {  // 130 tkill (sig in a1) / 131 tgkill (sig in a2)
            long sig_arg = (nr == 130) ? a1 : a2;
            if (sig_arg == 31) {
                ret = 0;  // swallowed: SIGSYS is never sent for them
            } else {
                ret = nv_seccomp_svc(nr, a0, a1, a2, a3);
            }
        }
        uc->uc_mcontext.regs[0] = ret;
        uc->uc_mcontext.pc =
            reinterpret_cast<uintptr_t>(info->si_call_addr) + 4;
        return;
    }

    char sc_path[168];
    sc_path[0] = 0;
    bool sc_have_path = false;
    NvTidSlot* sc_guard = nv_tid_acquire(g_sc_tid_slots);
    if (sc_guard) {
        // All trapped numbers carry the path pointer in arg1.
        char path[168];
        int plen = 0;
        const char* p = reinterpret_cast<const char*>(static_cast<uintptr_t>(a1));
        if (p) {
            while (plen < static_cast<int>(sizeof(path)) - 1 && p[plen]) {
                path[plen] = p[plen];
                plen++;
            }
        }
        path[plen] = 0;
        for (int i = 0; i <= plen; i++) sc_path[i] = path[i];
        sc_have_path = true;
        bool proc_path = false;
        for (int i = 0; i + 4 < plen; i++) {
            if (path[i] == '/' && path[i + 1] == 'p' && path[i + 2] == 'r' &&
                path[i + 3] == 'o' && path[i + 4] == 'c') {
                proc_path = true;
                break;
            }
        }
        uintptr_t pc = reinterpret_cast<uintptr_t>(info->si_call_addr);
        const ScModule* mod = sc_find(pc);
        bool shell_lib = mod && sc_streq(mod->name, "libDexHelper.so");
        if ((proc_path || shell_lib || mod == nullptr) && g_sc_logged < 4000) {
            g_sc_logged++;
            sc_write_diag(nr, mod, pc, path, a0);
        }
        // v83 (log-only, TRAP seat, same rule as the NOTIF seat):
        // signal-handler safe — sc_app + svc write only, no libc.
        // No behaviour change; the call is emulated below as usual.
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            sc_is_v83_open_path(path) && g_sc_log_fd >= 0) {
            static volatile long v83_trap_logged = 0;
            if (v83_trap_logged < 512) {
                v83_trap_logged++;
                char vb[512];
                int vl = 0;
                const int vcap = static_cast<int>(sizeof(vb));
                sc_app(vb, vl, vcap, "V83 OPEN nr=");
                sc_app_dec(vb, vl, vcap, nr);
                sc_app(vb, vl, vcap, " tid=");
                sc_app_dec(vb, vl, vcap,
                           nv_seccomp_svc(__NR_gettid, 0, 0, 0, 0));
                sc_app(vb, vl, vcap, " by=");
                if (mod) {
                    sc_app(vb, vl, vcap, mod->name);
                    sc_app(vb, vl, vcap, "+0x");
                    sc_app_hex(vb, vl, vcap, pc - mod->lo);
                } else {
                    sc_app(vb, vl, vcap, "?@0x");
                    sc_app_hex(vb, vl, vcap, pc);
                }
                sc_app(vb, vl, vcap, " dirfd=");
                sc_app_dec(vb, vl, vcap, a0);
                sc_app(vb, vl, vcap, " path=");
                sc_app(vb, vl, vcap, path);
                sc_app(vb, vl, vcap, "\n");
                vb[vl] = 0;
                nv_seccomp_svc(__NR_write, g_sc_log_fd,
                               reinterpret_cast<long>(vb), vl, 0);
            }
        }
        // v85 (log-only, TRAP seat, same rule as the NOTIF seat):
        // every CM open request. See the NOTIF-seat comment for
        // why the predicate is all-openat, not module==loader.
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity") &&
            g_sc_log_fd >= 0) {
            static volatile long v85_trap_logged = 0;
            if (v85_trap_logged < 16384) {
                v85_trap_logged++;
                char vb[512];
                int vl = 0;
                const int vcap = static_cast<int>(sizeof(vb));
                sc_app(vb, vl, vcap, "V85 OPEN nr=");
                sc_app_dec(vb, vl, vcap, nr);
                sc_app(vb, vl, vcap, " tid=");
                sc_app_dec(vb, vl, vcap,
                           nv_seccomp_svc(__NR_gettid, 0, 0, 0, 0));
                sc_app(vb, vl, vcap, " by=");
                if (mod) {
                    sc_app(vb, vl, vcap, mod->name);
                    sc_app(vb, vl, vcap, "+0x");
                    sc_app_hex(vb, vl, vcap, pc - mod->lo);
                } else {
                    sc_app(vb, vl, vcap, "?@0x");
                    sc_app_hex(vb, vl, vcap, pc);
                }
                sc_app(vb, vl, vcap, " dirfd=");
                sc_app_dec(vb, vl, vcap, a0);
                sc_app(vb, vl, vcap, " path=");
                sc_app(vb, vl, vcap, path);
                sc_app(vb, vl, vcap, "\n");
                vb[vl] = 0;
                nv_seccomp_svc(__NR_write, g_sc_log_fd,
                               reinterpret_cast<long>(vb), vl, 0);
            }
        }
        nv_tid_release(sc_guard);
    }

    if (g_sc_log_fd >= 0) {
        char eb[8];
        int el = 0;
        sc_app(eb, el, 8, "E\n");
        nv_seccomp_svc(__NR_write, g_sc_log_fd,
                       reinterpret_cast<long>(eb), el, 0);
    }
    // Phase 1b: direct-svc readers of /proc maps get the rewritten
    // view via a memfd, exactly like the GOT layer serves libc readers.
    long ret = -1;
    bool served_maps = false;
    if (sc_have_path && (nr == __NR_openat || nr == __NR_openat2) &&
        sc_path_is_maps(sc_path)) {
        long oflags = -1;
        if (nr == __NR_openat) {
            oflags = a2;
        } else if (a2) {
            oflags = static_cast<long>(
                *reinterpret_cast<uint64_t*>(a2));  // open_how.flags
        }
        if (oflags >= 0) {
            long mfd = sc_serve_maps(oflags);
            if (mfd >= 0) {
                ret = mfd;
                served_maps = true;
                if (g_sc_log_fd >= 0) {
                    char mb[8];
                    int ml = 0;
                    sc_app(mb, ml, 8, "M\n");
                    nv_seccomp_svc(__NR_write, g_sc_log_fd,
                                   reinterpret_cast<long>(mb), ml, 0);
                }
            }
        }
    }
    // v82 (B2, TRAP seat): same refusal as the NOTIF branch —
    // the CM guest's own apk copy may not be unlinked; answer
    // -EACCES, exactly what a stock install returns.
    if (nr == __NR_unlinkat && sc_have_path &&
        sc_is_own_apk_path(sc_path)) {
        if (g_sc_log_fd >= 0) {
            char ub[320];
            int ul = 0;
            const int ucap = static_cast<int>(sizeof(ub));
            sc_app(ub, ul, ucap, "V82 BLOCK unlinkat path=");
            sc_app(ub, ul, ucap, sc_path);
            sc_app(ub, ul, ucap, " -> -EACCES\n");
            ub[ul] = 0;
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(ub), ul, 0);
        }
        uc->uc_mcontext.regs[0] = -13;  // -EACCES
        uc->uc_mcontext.pc =
            reinterpret_cast<uintptr_t>(info->si_call_addr) + 4;
        return;
    }
    // v84 (launch109, TRAP seat): same refusal for the CM guest's
    // instance lib dir — a stock install cannot unlink /data/app
    // lib files, so answer -EACCES there too.
    if (nr == __NR_unlinkat && sc_have_path &&
        sc_is_v84_lib_path(sc_path)) {
        if (g_sc_log_fd >= 0) {
            char ub[320];
            int ul = 0;
            const int ucap = static_cast<int>(sizeof(ub));
            sc_app(ub, ul, ucap, "V84 BLOCK unlinkat path=");
            sc_app(ub, ul, ucap, sc_path);
            sc_app(ub, ul, ucap, " -> -EACCES\n");
            ub[ul] = 0;
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(ub), ul, 0);
        }
        uc->uc_mcontext.regs[0] = -13;  // -EACCES
        uc->uc_mcontext.pc =
            reinterpret_cast<uintptr_t>(info->si_call_addr) + 4;
        return;
    }
    if (!served_maps) {
        // F3 (launch82): the CM shell stub open()s the synthetic
        // stock path it extracted from the served maps; resolve it
        // back to the guest's real lib file and emulate with the
        // substituted path (arg1 in both openat and openat2).
        char rpath[256];
        if (sc_have_path &&
            (nr == __NR_openat || nr == __NR_openat2) &&
            sc_redirect_shell_lib(sc_path, rpath, sizeof(rpath))) {
            ret = nv_seccomp_svc(nr, a0,
                                 reinterpret_cast<long>(rpath),
                                 a2, a3);
        } else {
            // Emulate the call unchanged through the trampoline
            // and resume just past the svc instruction.
            ret = nv_seccomp_svc(nr, a0, a1, a2, a3);
        }
    }
    if (g_sc_log_fd >= 0) {
        char rb[8];
        int rl = 0;
        sc_app(rb, rl, 8, "R\n");
        nv_seccomp_svc(__NR_write, g_sc_log_fd,
                       reinterpret_cast<long>(rb), rl, 0);
    }
    // Phase 1a: fd symlink targets served to direct-svc callers must
    // be rewritten exactly like the GOT layer rewrites them for libc
    // callers — the raw targets betray the virtual layout.
    if (nr == __NR_readlinkat && ret > 0) {
        char* buf = reinterpret_cast<char*>(a2);
        long bufsz = a3;
        if (buf && bufsz > 1 && ret <= bufsz && ret < 500) {
            char orig[512];
            long n = ret;
            for (long i = 0; i < n; i++) orig[i] = buf[i];
            orig[n] = 0;
            char rw[512];
            int rlen = sc_rewrite_fd_target(orig, rw, 500);
            if (rlen > 0 && rlen < bufsz) {
                for (int i = 0; i < rlen; i++) buf[i] = rw[i];
                ret = rlen;
            }
        }
    }
    uc->uc_mcontext.regs[0] = ret;
    uc->uc_mcontext.pc = reinterpret_cast<uintptr_t>(info->si_call_addr) + 4;
}

#endif  // __aarch64__
