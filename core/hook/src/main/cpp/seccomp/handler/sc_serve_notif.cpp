// 模块 seccomp/handler/sc_serve_notif（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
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

bool sc_serve_notif(struct seccomp_notif* req,
                    struct seccomp_notif_resp* resp) {
    resp->id = req->id;
    resp->val = 0;
    resp->error = 0;
    resp->flags = 0;
    long nr = req->data.nr;
    unsigned long a0 = req->data.args[0];
    unsigned long a1 = req->data.args[1];
    unsigned long a2 = req->data.args[2];
    unsigned long a3 = req->data.args[3];
    uintptr_t ip = static_cast<uintptr_t>(req->data.instruction_pointer);
    const ScModule* mod = sc_find(ip);
    const char* modname = mod ? mod->name : "?";

    // Signal-channel calls first: watch them, and never let a
    // SIGSYS be sent at the guest's request.
    long sig = -1;
    if (nr == 129 || nr == 130 || nr == 424) sig = static_cast<long>(a1);
    if (nr == 131 || nr == 297) sig = static_cast<long>(a2);
    if (sig >= 0) {
        if (sig == 31) {
            sc_slogf("NS nr=%ld sig=31 SWALLOWED by=%s tid=%u\n",
                     nr, modname, req->pid);
            resp->val = 0;
            return false;
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }
    if (nr == 134) {  // rt_sigaction
        // v70 (CM guest): swallow raw installs for the fault
        // signals — the kernel seat belongs to the raw-installed
        // witness (see the v70 note at g_segvw_raw_mode). Report
        // success without executing the call; a caller asking for
        // the previous disposition gets the true current one (the
        // witness) in kernel layout. The engine's own installs go
        // through the exempt svc trampoline and never land here;
        // foreign-process threads keep the normal path.
        if ((a0 == 11 || a0 == 7 || a0 == 4) &&
            sc_tid_is_own_thread(req->pid) &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity")) {
            unsigned long reqh = 0;
            if (a1) {
                reqh = *reinterpret_cast<unsigned long*>(
                    static_cast<uintptr_t>(a1));
            }
            sc_slogf("NS134 swallow sig=%lu req=0x%lx by=%s "
                     "tid=%u\n",
                     a0, reqh, modname, req->pid);
            if (a2) {
                unsigned long* o = reinterpret_cast<unsigned long*>(
                    static_cast<uintptr_t>(a2));
                o[0] = reinterpret_cast<unsigned long>(
                    &segvw_handler);
                o[1] = SA_SIGINFO | SA_ONSTACK;
                o[2] = 0;
                o[3] = 0;
            }
            resp->val = 0;
            resp->flags = 0;
            return false;
        }
        if (a0 == 31 && a1 != 0) {
            sc_slogf("NS134 set SIGSYS disposition by=%s tid=%u\n",
                     modname, req->pid);
        }
        // v65: also log fault-signal disposition changes (CM guest)
        // with the handler word, to catch a handler installed below
        // libsigchain via raw syscalls (invisible to the v64
        // witness's libc-level query). Own threads only for the
        // deref — the address space is this process's own.
        if ((a0 == 11 || a0 == 7 || a0 == 4) && a1 != 0 &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity")) {
            unsigned long h = 0;
            if (sc_tid_is_own_thread(req->pid)) {
                h = *reinterpret_cast<unsigned long*>(
                    static_cast<uintptr_t>(a1));
            }
            sc_slogf("NS134 set sig=%lu handler=0x%lx by=%s "
                     "tid=%u\n",
                     a0, h, modname, req->pid);
        }
        // v69 (CM guest): strip the fault-signal bits from the
        // handler's sa_mask before the install lands. While ANY
        // handler runs, the thread's mask is (saved | sa_mask |
        // signo); a fat sa_mask (sigfillset is common in
        // collection/anti-debug code) re-blocks SIGSEGV for the
        // whole handler body AND gets baked into the saved mask
        // of any nested delivery — both windows turn a hardware
        // fault into the silent masked kill the v65 procmask
        // guard cannot see. Kernel sigaction layout (aarch64):
        // handler@0, flags@8, restorer@16, mask@24 (1 word).
        if (a1 != 0 && sc_tid_is_own_thread(req->pid) &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity")) {
            unsigned long* mp = reinterpret_cast<unsigned long*>(
                static_cast<uintptr_t>(a1) + 24);
            unsigned long sm = *mp;
            const unsigned long kFaultBits =
                (1UL << 10) | (1UL << 6) | (1UL << 3);
            if (sm & kFaultBits) {
                sc_slogf("NS134 samask strip sig=%lu m=0x%lx by=%s "
                         "tid=%u\n",
                         a0, sm, modname, req->pid);
                *mp = sm & ~kFaultBits;
            }
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }
    if (nr == 139) {  // rt_sigreturn
        // v69 (CM guest): the frame-restoration hole — sigreturn
        // restores the mask saved at delivery time without any
        // rt_sigprocmask call, so a saved mask that still carries
        // fault bits (baked in by a nested delivery under a fat
        // sa_mask, or predating the v65 guard) re-blocks SIGSEGV
        // invisibly. Read the tracee's SP at syscall entry from
        // /proc/self/task/<tid>/syscall (it points at the
        // rt_sigframe), validate the frame, and strip the fault
        // bits from uc_sigmask in place before CONTINUE.
        if (sc_tid_is_own_thread(req->pid) &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity")) {
            sc_sigreturn_guard(req->pid);
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }
    if (nr == 135) {  // rt_sigprocmask
        if (sc_tid_is_own_thread(req->pid) && a1 &&
            (a0 == 0 || a0 == 2)) {
            unsigned long* setp = reinterpret_cast<unsigned long*>(
                static_cast<uintptr_t>(a1));
            unsigned long m = *setp;
            if ((m >> 30) & 1) {
                sc_slogf("NS135 block SIGSYS how=%lu by=%s tid=%u\n",
                         a0, modname, req->pid);
            }
            // v65 mask guard (CM guest): a synchronous fault
            // (SIGSEGV/SIGBUS/SIGILL) that fires while its signal
            // is blocked is force-killed by the kernel without
            // running any handler and without a tombstone — the
            // exact launch84/86/87 death fingerprint (the v64
            // witness, duly installed and never displaced, was
            // never invoked). Strip the fault-signal bits from
            // BLOCK/SETMASK sets in place (same-process
            // supervision: the set buffer is the caller's own
            // memory) and let the call continue with the patched
            // set. Bits: signal N is bit N-1 → SEGV 10, BUS 6,
            // ILL 3.
            const unsigned long kFaultBits =
                (1UL << 10) | (1UL << 6) | (1UL << 3);
            if ((m & kFaultBits) &&
                sc_streq(g_sc_guest_pkg,
                         "com.greenpoint.android.mc10086.activity")) {
                sc_slogf("NS135 guard strip how=%lu m=0x%lx by=%s "
                         "tid=%u\n",
                         a0, m, modname, req->pid);
                *setp = m & ~kFaultBits;
            }
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }

    if (nr == __NR_unlinkat) {
        // v82 (B2): refuse deletion of the CM guest's own apk
        // copy with the answer a stock install would give
        // (-EACCES), and let every other unlink through. All CM
        // unlinkat calls are logged (bounded) so a gate miss —
        // e.g. a dirfd-relative path — still leaves evidence.
        if (!sc_streq(g_sc_guest_pkg,
                      "com.greenpoint.android.mc10086.activity")) {
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            return false;
        }
        char path[256];
        sc_copy_remote_str(req->pid, a1, path, sizeof(path));
        if (sc_is_own_apk_path(path)) {
            sc_slogf("V82 BLOCK unlinkat tid=%u by=%s dirfd=%ld "
                     "path=%s -> -EACCES\n",
                     req->pid, modname, static_cast<long>(a0),
                     path);
            resp->val = 0;
            resp->error = 13;  // EACCES
            resp->flags = 0;
            return false;
        }
        // v84 (launch109): same refusal for the CM guest's
        // instance lib dir, so the post-agree bulk lib deletion
        // lands as -EACCES exactly as on a stock install.
        if (sc_is_v84_lib_path(path)) {
            sc_slogf("V84 BLOCK unlinkat tid=%u by=%s dirfd=%ld "
                     "path=%s -> -EACCES\n",
                     req->pid, modname, static_cast<long>(a0),
                     path);
            resp->val = 0;
            resp->error = 13;  // EACCES
            resp->flags = 0;
            return false;
        }
        static volatile long v82_pass_logged = 0;
        if (v82_pass_logged < 512) {
            v82_pass_logged++;
            sc_slogf("V82 pass unlinkat tid=%u by=%s dirfd=%ld "
                     "path=%s\n",
                     req->pid, modname, static_cast<long>(a0),
                     path);
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }

    // v89 (launch115): syscall-level mapping witness, record-only.
    // The BPF pre-filter already limited mmap/mprotect to PROT_EXEC
    // transitions; memfd_create is unfiltered (rare). Never deny,
    // never rewrite: log and CONTINUE, exactly like the V82 pass path.
    // Gate mirrors hooked_mmap: v89 window AND (probe-all OR CM guest).
    // by= is the supervisor's module resolution (same as V82 lines);
    // ip= is the raw syscall instruction address for offline attribution
    // against the run-as maps snapshot (v85 lesson: never resolve the
    // module inside the hot path beyond what sc_find already gives).
    if (g_v89_syscall &&
        g_v89_window_open.load(std::memory_order_relaxed) &&
        (g_v87_probe_all ||
         sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity"))) {
        if (nr == __NR_mmap || nr == __NR_mprotect ||
            nr == __NR_memfd_create) {
            static std::atomic<long> v89_logged{0};
            long n = v89_logged.fetch_add(1, std::memory_order_relaxed);
            if (n < 4096) {
                if (nr == __NR_mmap) {
                    sc_slogf("V89 MMAP tid=%u by=%s ip=0x%lx len=%lu "
                             "prot=0x%lx flags=0x%lx fd=%ld\n",
                             req->pid, modname, (unsigned long)ip, a1, a2,
                             a3, (long)req->data.args[4]);
                } else if (nr == __NR_mprotect) {
                    sc_slogf("V89 MPROTECT tid=%u by=%s ip=0x%lx "
                             "addr=0x%lx len=%lu prot=0x%lx\n",
                             req->pid, modname, (unsigned long)ip, a0, a1,
                             a2);
                } else {
                    sc_slogf("V89 MEMFD tid=%u by=%s ip=0x%lx flags=%lu\n",
                             req->pid, modname, (unsigned long)ip, a1);
                }
            } else if (n == 4096) {
                sc_slogf("V89 CAP\n");
            }
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            return false;
        }
    }

    // v92 (launch118): combined raw mapping witness, record-only.
    if (g_v92_probe &&
        g_v89_window_open.load(std::memory_order_relaxed) &&
        (g_v87_probe_all ||
         sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity"))) {
        if (nr == __NR_mmap || nr == __NR_mprotect ||
            nr == __NR_memfd_create) {
            static std::atomic<long> v92_logged{0};
            long n = v92_logged.fetch_add(1, std::memory_order_relaxed);
            if (n < 4096) {
                if (nr == __NR_mmap) {
                    sc_slogf("V92 MMAP tid=%u by=%s ip=0x%lx len=%lu "
                             "prot=0x%lx flags=0x%lx fd=%ld\n",
                             req->pid, modname, (unsigned long)ip, a1, a2,
                             a3, (long)req->data.args[4]);
                } else if (nr == __NR_mprotect) {
                    sc_slogf("V92 MPROTECT tid=%u by=%s ip=0x%lx "
                             "addr=0x%lx len=%lu prot=0x%lx\n",
                             req->pid, modname, (unsigned long)ip, a0, a1, a2);
                } else {
                    sc_slogf("V92 MEMFD tid=%u by=%s ip=0x%lx flags=%lu\n",
                             req->pid, modname, (unsigned long)ip, a1);
                }
            } else if (n == 4096) {
                sc_slogf("V92 CAP\n");
            }
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            return false;
        }
    }

    // v91 (diagnostic only, launch117): NOTIF pread existence probe.
    // BPF already pre-filtered to count 20/64; here the fd set
    // attributes the call to a loader lib. No CM gate, no window
    // gate: the fd set itself restricts attribution to key fds,
    // and the TRAP-ALIVE line is meant for noise rounds too.
    // Record-only CONTINUE.
    if ((g_v91_probe || g_v92_probe) && nr == __NR_pread64) {
        static std::atomic<long> v91_logged{0};
        static std::atomic<int> v91_alive{0};
        int lib = sc_v91_lookup_fd(static_cast<long>(a0));
        if (lib != 0) {
            long n = v91_logged.fetch_add(1, std::memory_order_relaxed);
            if (n < 64) {
                sc_slogf("%s lib=%s fd=%ld count=%lu "
                         "offset=0x%lx tid=%u seq=%ld\n",
                         g_v92_probe ? "V92 PREAD" : "V91 PREAD",
                         lib == 1 ? "DexHelper" : "dexjni",
                         static_cast<long>(a0),
                         static_cast<unsigned long>(a2),
                         static_cast<unsigned long>(a3),
                         req->pid, n);
            } else if (n == 64) {
                sc_slogf("%s\n", g_v92_probe ? "V92 CAP" : "V91 CAP");
            }
        } else if (v91_alive.fetch_add(1, std::memory_order_relaxed) == 0) {
            sc_slogf("%s fd=%ld count=%lu tid=%u\n",
                     g_v92_probe ? "V92 TRAP-ALIVE" : "V91 TRAP-ALIVE",
                     static_cast<long>(a0),
                     static_cast<unsigned long>(a2),
                     req->pid);
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }

    if (nr == __NR_openat || nr == __NR_openat2 ||
        nr == __NR_readlinkat || nr == __NR_faccessat ||
        nr == __NR_faccessat2 || nr == __NR_newfstatat) {
        char path[256];
        sc_copy_remote_str(req->pid, a1, path, sizeof(path));
        bool proc_path = false;
        for (int i = 0; path[i] && i + 4 < 250; i++) {
            if (path[i] == '/' && path[i + 1] == 'p' &&
                path[i + 2] == 'r' && path[i + 3] == 'o' &&
                path[i + 4] == 'c') {
                proc_path = true;
                break;
            }
        }
        bool shell_lib = mod && sc_streq(mod->name, "libDexHelper.so");
        if ((proc_path || shell_lib || mod == nullptr) &&
            g_sc_logged < 4000) {
            g_sc_logged++;
            sc_slogf("SC%ld tid=%u by=%s+0x%lx dirfd=%ld path=%s\n",
                     nr, req->pid, modname,
                     mod ? static_cast<unsigned long>(ip - mod->lo) : 0UL,
                     static_cast<long>(a0), path);
        }
        // v83 (log-only, openat/openat2 only): record every open
        // of a SecNeo loader lib for the CM guest. No behaviour
        // change — execution falls through to the maps/F3/CONTINUE
        // handling below exactly as before.
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            sc_is_v83_open_path(path)) {
            static volatile long v83_open_logged = 0;
            if (v83_open_logged < 512) {
                v83_open_logged++;
                sc_slogf("V83 OPEN nr=%ld tid=%u by=%s+0x%lx "
                         "dirfd=%ld path=%s\n",
                         nr, req->pid, modname,
                         mod ? static_cast<unsigned long>(ip - mod->lo) : 0UL,
                         static_cast<long>(a0), path);
            }
        }
        // v85 (log-only, openat/openat2 only): record EVERY CM
        // open request, not just dexvmp-named paths. Correction
        // to the approved design: mod is resolved from the
        // syscall-site IP, and the loader calls libc PLT (by=
        // libc.so) or unmapped code (by=?) — never from inside
        // libdexjni.so itself (its RX has no svc) — so a
        // module==loader predicate would catch nothing. The
        // loader's key-file open is found by path + timing
        // (between DexHelper load and the cL call) at analysis
        // time. No behaviour change — falls through below.
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity")) {
            static volatile long v85_open_logged = 0;
            if (v85_open_logged < 16384) {
                v85_open_logged++;
                sc_slogf("V85 OPEN nr=%ld tid=%u by=%s+0x%lx "
                         "dirfd=%ld path=%s\n",
                         nr, req->pid, modname,
                         mod ? static_cast<unsigned long>(ip - mod->lo) : 0UL,
                         static_cast<long>(a0), path);
            }
        }
        if (nr == __NR_readlinkat) {
            if (!sc_tid_is_own_thread(req->pid)) {
                resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                return false;
            }
            long r = nv_seccomp_svc(nr, static_cast<long>(a0),
                                    static_cast<long>(a1),
                                    static_cast<long>(a2),
                                    static_cast<long>(a3));
            if (r < 0) {
                // Let the kernel produce the genuine result.
                resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                return false;
            }
            if (r > 0) {
                char* buf = reinterpret_cast<char*>(
                    static_cast<uintptr_t>(a2));
                long bufsz = static_cast<long>(a3);
                if (buf && bufsz > 1 && r <= bufsz && r < 500) {
                    char orig[512];
                    for (long i = 0; i < r; i++) orig[i] = buf[i];
                    orig[r] = 0;
                    char rw[512];
                    int rlen = sc_rewrite_fd_target(orig, rw, 500);
                    if (rlen > 0 && rlen < bufsz) {
                        for (int i = 0; i < rlen; i++) buf[i] = rw[i];
                        r = rlen;
                    }
                }
            }
            resp->val = r;
            return false;
        }
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            sc_path_is_maps(path)) {
            long oflags = -1;
            if (nr == __NR_openat) {
                oflags = static_cast<long>(a2);
            } else if (a2 && sc_tid_is_own_thread(req->pid)) {
                oflags = static_cast<long>(
                    *reinterpret_cast<uint64_t*>(
                        static_cast<uintptr_t>(a2)));
            }
            if (oflags >= 0 && (oflags & 3) == 0 &&
                !g_sc_maps_real) {
                long mfd = sc_serve_maps(oflags);
                if (mfd >= 0) {
                    uint64_t idv = req->id;
                    if (ioctl(g_sc_listener_fd, SC_NOTIF_ID_VALID,
                              &idv) != 0) {
                        close(static_cast<int>(mfd));
                        sc_slogf("NMAPDROP pid=%u (died during "
                                 "serve)\n", req->pid);
                        return true;
                    }
                    if (sc_tid_is_own_thread(req->pid)) {
                        // Same-process supervision: supervisor and
                        // target share one fd table, so the memfd
                        // is already a valid fd for the caller.
                        // Answer with the fd number directly in the
                        // response value — no ADDFD (on this kernel
                        // an in-process ADDFD answered "success" yet
                        // the caller never resumed; v19-v21 all
                        // wedged right there). Ownership passes to
                        // the caller: do NOT close.
                        resp->val = mfd;
                        resp->error = 0;
                        resp->flags = 0;
                        sc_slogf("NMAP tid=%u fd=%ld (direct)\n",
                                 req->pid, mfd);
                        return false;
                    }
                    // Descendant (forked checker): its fd table is
                    // a fork copy, so our memfd number means nothing
                    // there — install it into the child's table with
                    // ADDFD (the standard cross-process use case).
                    struct seccomp_notif_addfd ad;
                    memset(&ad, 0, sizeof(ad));
                    ad.id = req->id;
                    ad.srcfd = static_cast<unsigned>(mfd);
                    ad.newfd_flags = (oflags & 02000000) ? 02000000 : 0;
                    long nfd = ioctl(g_sc_listener_fd,
                                     SC_NOTIF_ADDFD, &ad);
                    close(static_cast<int>(mfd));
                    if (nfd >= 0) {
                        sc_slogf("NMAPX tid=%u fd=%ld\n", req->pid, nfd);
                        return true;
                    }
                    sc_slogf("NMAPXFAIL tid=%u errno=%d\n",
                             req->pid, errno);
                }
            }
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            return false;
        }
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            !sc_path_is_maps(path)) {
            // F3 (launch82): resolve the CM stub's open of the
            // synthetic stock lib path back to the guest's real
            // lib file and emulate the open here (a CONTINUE
            // cannot substitute the path). Answer mechanics
            // mirror the maps branch above.
            char rpath[256];
            if (sc_redirect_shell_lib(path, rpath, sizeof(rpath))) {
                long oflags = -1;
                long omode = 0;
                if (nr == __NR_openat) {
                    oflags = static_cast<long>(a2);
                    omode = static_cast<long>(a3);
                } else if (a2 && sc_tid_is_own_thread(req->pid)) {
                    const uint64_t* how =
                        reinterpret_cast<const uint64_t*>(
                            static_cast<uintptr_t>(a2));
                    oflags = static_cast<long>(how[0]);
                    omode = static_cast<long>(how[1]);
                }
                if (oflags >= 0) {
                    long rfd = nv_seccomp_svc(
                        __NR_openat, -100,
                        reinterpret_cast<long>(rpath), oflags,
                        (oflags & 0100) ? omode : 0);
                    if (rfd >= 0) {
                        uint64_t idv = req->id;
                        if (ioctl(g_sc_listener_fd,
                                  SC_NOTIF_ID_VALID, &idv) != 0) {
                            close(static_cast<int>(rfd));
                            sc_slogf("NREDIRDROP tid=%u\n",
                                     req->pid);
                            return true;
                        }
                        if (sc_tid_is_own_thread(req->pid)) {
                            resp->val = rfd;
                            resp->error = 0;
                            resp->flags = 0;
                            sc_slogf("NREDIR tid=%u fd=%ld "
                                     "(direct)\n",
                                     req->pid, rfd);
                            if (g_v91_probe || g_v92_probe) {
                                int lib = sc_v91_lib_tag(path);
                                if (lib != 0) {
                                    sc_v91_record_fd(rfd, lib);
                                    sc_v91_snapshot(lib == 1 ? "DexHelper"
                                                             : "dexjni");
                                }
                            }
                            return false;
                        }
                        struct seccomp_notif_addfd ad;
                        memset(&ad, 0, sizeof(ad));
                        ad.id = req->id;
                        ad.srcfd = static_cast<unsigned>(rfd);
                        ad.newfd_flags =
                            (oflags & 02000000) ? 02000000 : 0;
                        long nfd = ioctl(g_sc_listener_fd,
                                         SC_NOTIF_ADDFD, &ad);
                        close(static_cast<int>(rfd));
                        if (nfd >= 0) {
                            sc_slogf("NREDIRX tid=%u fd=%ld\n",
                                     req->pid, nfd);
                            if (g_v91_probe || g_v92_probe) {
                                int lib = sc_v91_lib_tag(path);
                                if (lib != 0) {
                                    sc_v91_record_fd(nfd, lib);
                                    sc_v91_snapshot(lib == 1 ? "DexHelper"
                                                             : "dexjni");
                                }
                            }
                            return true;
                        }
                        sc_slogf("NREDIRXFAIL tid=%u errno=%d\n",
                                 req->pid, errno);
                    } else {
                        sc_slogf("NREDIRFAIL tid=%u path=%s\n",
                                 req->pid, rpath);
                    }
                }
            }
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }
    resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    return false;
}

#endif  // __aarch64__
