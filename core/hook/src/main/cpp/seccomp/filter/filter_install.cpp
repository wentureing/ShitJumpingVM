// 模块 seccomp/filter/filter_install（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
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

long sc_install_prog(const struct sock_filter* f, size_t n,
                            bool notif, bool tsync, const char* ver) {
    char paren[16] = "";   // " (v89)"
    char inline_sfx[16] = "";  // "v89, "
    if (ver != nullptr && ver[0] != '\0') {
        snprintf(paren, sizeof(paren), " (%s)", ver);
        snprintf(inline_sfx, sizeof(inline_sfx), "%s, ", ver);
    }

    struct sock_fprog prog;
    prog.len = static_cast<unsigned short>(n);
    prog.filter = const_cast<struct sock_filter*>(f);

    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (notif) {
        unsigned flags = SECCOMP_FILTER_FLAG_NEW_LISTENER;
        if (tsync) flags |= SECCOMP_FILTER_FLAG_TSYNC;
        long fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
        if (fd >= 0) {
            LOGI("seccomp-diag: USER_NOTIF filter installed%s, listener=%ld flags=0x%x",
                 paren, fd, flags);
            return fd;
        }
        LOGE("seccomp-diag: USER_NOTIF install FAILED%s (errno=%d flags=0x%x)",
             paren, errno, flags);
        return -1;
    }
    long rc = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                      SECCOMP_FILTER_FLAG_TSYNC, &prog);
    if (rc == 0) {
        LOGI("seccomp-diag: filter installed (%sTSYNC)", inline_sfx);
        return 0;
    }
    int e1 = errno;
    rc = prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
    if (rc == 0) {
        LOGI("seccomp-diag: filter installed (%sprctl, single thread + inheritors)",
             inline_sfx);
        return 0;
    }
    LOGE("seccomp-diag: filter install FAILED%s (seccomp errno=%d, prctl errno=%d)",
         paren, e1, errno);
    return -1;
}

long sc_install_filter_ex(bool notif, bool with_signals = true,
                          bool tsync = true) {
#if !defined(__aarch64__)
    (void)notif;
    (void)with_signals;
    (void)tsync;
    return -1;
#else
    const unsigned s_kill = with_signals ? 129 : 0x3FFFFF10u;
    const unsigned s_tkill = with_signals ? 130 : 0x3FFFFF11u;
    const unsigned s_tgkill = with_signals ? 131 : 0x3FFFFF12u;
    const unsigned s_sigaction = with_signals ? 134 : 0x3FFFFF13u;
    const unsigned s_sigprocmask = with_signals ? 135 : 0x3FFFFF14u;
    const unsigned s_tgsigqueue = with_signals ? 297 : 0x3FFFFF15u;
    const unsigned s_pidfd = with_signals ? 424 : 0x3FFFFF16u;
    // v69: rt_sigreturn joins the dispatch in NOTIF mode only (in
    // TRAP mode trapping it would break the handler's own return).
    const unsigned s_sigreturn = (notif && with_signals)
        ? 139 : 0x3FFFFF17u;
    const unsigned t_openat = (g_sc_trap_mask & 0x01) ? __NR_openat : 0x3FFFFF00u;
    const unsigned t_openat2 = (g_sc_trap_mask & 0x02) ? __NR_openat2 : 0x3FFFFF01u;
    const unsigned t_readlinkat = (g_sc_trap_mask & 0x04) ? __NR_readlinkat : 0x3FFFFF02u;
    const unsigned t_faccessat = (g_sc_trap_mask & 0x08) ? __NR_faccessat : 0x3FFFFF03u;
    const unsigned t_faccessat2 = (g_sc_trap_mask & 0x10) ? __NR_faccessat2 : 0x3FFFFF04u;
    const unsigned t_newfstatat = (g_sc_trap_mask & 0x20) ? __NR_newfstatat : 0x3FFFFF05u;
    const unsigned t_unlinkat = (g_sc_trap_mask & 0x40) ? __NR_unlinkat : 0x3FFFFF06u;
    uintptr_t svc = reinterpret_cast<uintptr_t>(&nv_seccomp_svc_point);
    uint32_t lo = static_cast<uint32_t>(svc & 0xffffffffu);
    uint32_t hi = static_cast<uint32_t>(svc >> 32);
    const unsigned kOutcome = notif ? SECCOMP_RET_USER_NOTIF
                                    : SECCOMP_RET_TRAP;
    // Layout (26 insns): arch check -> nr dispatch (15 numbers,
    // indices 3..17) -> trampoline-IP check (19..23) -> OUTCOME
    // (24) / ALLOW (25). Signal-channel numbers are always in the
    // dispatch: under NOTIF they can be watched and neutralized
    // without any signal ever being generated. v82: unlinkat joins
    // the dispatch (index 9) so the supervisor can refuse deletion
    // of the guest's own apk copy (see V82 branch in sc_serve_notif).
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 23),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat, 15, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat2, 14, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_readlinkat, 13, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat, 12, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat2, 11, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_newfstatat, 10, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_unlinkat, 9, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_kill, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tkill, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgkill, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigaction, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigprocmask, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgsigqueue, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_pidfd, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigreturn, 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 3),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo + 8, 2, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    return sc_install_prog(f, sizeof(f) / sizeof(f[0]), notif, tsync, nullptr);
#endif
}

long sc_install_filter_ex_v89(bool notif, bool with_signals = true,
                              bool tsync = true) {
#if !defined(__aarch64__)
    (void)notif;
    (void)with_signals;
    (void)tsync;
    return -1;
#else
    const unsigned s_kill = with_signals ? 129 : 0x3FFFFF10u;
    const unsigned s_tkill = with_signals ? 130 : 0x3FFFFF11u;
    const unsigned s_tgkill = with_signals ? 131 : 0x3FFFFF12u;
    const unsigned s_sigaction = with_signals ? 134 : 0x3FFFFF13u;
    const unsigned s_sigprocmask = with_signals ? 135 : 0x3FFFFF14u;
    const unsigned s_tgsigqueue = with_signals ? 297 : 0x3FFFFF15u;
    const unsigned s_pidfd = with_signals ? 424 : 0x3FFFFF16u;
    // v69: rt_sigreturn joins the dispatch in NOTIF mode only (in
    // TRAP mode trapping it would break the handler's own return).
    const unsigned s_sigreturn = (notif && with_signals)
        ? 139 : 0x3FFFFF17u;
    const unsigned t_openat = (g_sc_trap_mask & 0x01) ? __NR_openat : 0x3FFFFF00u;
    const unsigned t_openat2 = (g_sc_trap_mask & 0x02) ? __NR_openat2 : 0x3FFFFF01u;
    const unsigned t_readlinkat = (g_sc_trap_mask & 0x04) ? __NR_readlinkat : 0x3FFFFF02u;
    const unsigned t_faccessat = (g_sc_trap_mask & 0x08) ? __NR_faccessat : 0x3FFFFF03u;
    const unsigned t_faccessat2 = (g_sc_trap_mask & 0x10) ? __NR_faccessat2 : 0x3FFFFF04u;
    const unsigned t_newfstatat = (g_sc_trap_mask & 0x20) ? __NR_newfstatat : 0x3FFFFF05u;
    const unsigned t_unlinkat = (g_sc_trap_mask & 0x40) ? __NR_unlinkat : 0x3FFFFF06u;
    // v89: not mask-gated — this builder is only called when the
    // files/sc-mmap-syscall flag exists. aarch64 numbers from the
    // kernel headers: mmap 222, mprotect 226 (NOT 134 — that is
    // rt_sigaction), memfd_create 279. Use the macros, never literals.
    const unsigned t_mmap = __NR_mmap;
    const unsigned t_mprotect = __NR_mprotect;
    const unsigned t_memfd_create = __NR_memfd_create;
    uintptr_t svc = reinterpret_cast<uintptr_t>(&nv_seccomp_svc_point);
    uint32_t lo = static_cast<uint32_t>(svc & 0xffffffffu);
    uint32_t hi = static_cast<uint32_t>(svc >> 32);
    const unsigned kOutcome = notif ? SECCOMP_RET_USER_NOTIF
                                    : SECCOMP_RET_TRAP;
    const unsigned kProtExec = 0x4;  // PROT_EXEC
    const unsigned kArgsProt =
        offsetof(struct seccomp_data, args) + 2 * sizeof(__u64);
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 36),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat, 18, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat2, 17, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_readlinkat, 16, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat, 15, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat2, 14, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_newfstatat, 13, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_unlinkat, 12, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_kill, 11, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tkill, 10, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgkill, 9, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigaction, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigprocmask, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgsigqueue, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_pidfd, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigreturn, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mmap, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mprotect, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_memfd_create, 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA, 16),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 3),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo + 8, 2, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 11, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mmap, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mprotect, 4, 0),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsProt),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, kProtExec),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsProt),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, kProtExec),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    return sc_install_prog(f, sizeof(f) / sizeof(f[0]), notif, tsync, "v89");
#endif
}

long sc_install_filter_ex_v91(bool notif, bool with_signals = true,
                              bool tsync = true) {
#if !defined(__aarch64__)
    (void)notif;
    (void)with_signals;
    (void)tsync;
    return -1;
#else
    const unsigned s_kill = with_signals ? 129 : 0x3FFFFF10u;
    const unsigned s_tkill = with_signals ? 130 : 0x3FFFFF11u;
    const unsigned s_tgkill = with_signals ? 131 : 0x3FFFFF12u;
    const unsigned s_sigaction = with_signals ? 134 : 0x3FFFFF13u;
    const unsigned s_sigprocmask = with_signals ? 135 : 0x3FFFFF14u;
    const unsigned s_tgsigqueue = with_signals ? 297 : 0x3FFFFF15u;
    const unsigned s_pidfd = with_signals ? 424 : 0x3FFFFF16u;
    // v69: rt_sigreturn joins the dispatch in NOTIF mode only (in
    // TRAP mode trapping it would break the handler's own return).
    const unsigned s_sigreturn = (notif && with_signals)
        ? 139 : 0x3FFFFF17u;
    const unsigned t_openat = (g_sc_trap_mask & 0x01) ? __NR_openat : 0x3FFFFF00u;
    const unsigned t_openat2 = (g_sc_trap_mask & 0x02) ? __NR_openat2 : 0x3FFFFF01u;
    const unsigned t_readlinkat = (g_sc_trap_mask & 0x04) ? __NR_readlinkat : 0x3FFFFF02u;
    const unsigned t_faccessat = (g_sc_trap_mask & 0x08) ? __NR_faccessat : 0x3FFFFF03u;
    const unsigned t_faccessat2 = (g_sc_trap_mask & 0x10) ? __NR_faccessat2 : 0x3FFFFF04u;
    const unsigned t_newfstatat = (g_sc_trap_mask & 0x20) ? __NR_newfstatat : 0x3FFFFF05u;
    const unsigned t_unlinkat = (g_sc_trap_mask & 0x40) ? __NR_unlinkat : 0x3FFFFF06u;
    // v91: not mask-gated — this builder is only called when the
    // files/sc-v91-probe flag exists. aarch64 number from the
    // kernel headers: pread64 67. Use the macro, never literals.
    const unsigned t_pread64 = __NR_pread64;
    uintptr_t svc = reinterpret_cast<uintptr_t>(&nv_seccomp_svc_point);
    uint32_t lo = static_cast<uint32_t>(svc & 0xffffffffu);
    uint32_t hi = static_cast<uint32_t>(svc >> 32);
    const unsigned kOutcome = notif ? SECCOMP_RET_USER_NOTIF
                                    : SECCOMP_RET_TRAP;
    // pread count is args[2], same offset as the v89 prot check.
    const unsigned kArgsCount =
        offsetof(struct seccomp_data, args) + 2 * sizeof(__u64);
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 30),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat, 16, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat2, 15, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_readlinkat, 14, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat, 13, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat2, 12, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_newfstatat, 11, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_unlinkat, 10, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_kill, 9, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tkill, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgkill, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigaction, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigprocmask, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgsigqueue, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_pidfd, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigreturn, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_pread64, 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA, 12),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 3),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo + 8, 2, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 7, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_pread64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsCount),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x14, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x40, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    return sc_install_prog(f, sizeof(f) / sizeof(f[0]), notif, tsync, "v91");
#endif
}

long sc_install_filter_ex_v92(bool notif, bool with_signals = true,
                              bool tsync = true) {
#if !defined(__aarch64__)
    (void)notif; (void)with_signals; (void)tsync;
    return -1;
#else
    // 哨兵值（"永不命中"的 nr）四版统一为 0x3FFFFFxx：aarch64 最大 syscall 号约 452，
    // 0x3FFFFF00 = 1073741568 远大于它。v92 原用 0x3FFFF2xx，无语义差异，2026-12-03 统一。
    const unsigned s_kill = with_signals ? 129 : 0x3FFFFF10u;
    const unsigned s_tkill = with_signals ? 130 : 0x3FFFFF11u;
    const unsigned s_tgkill = with_signals ? 131 : 0x3FFFFF12u;
    const unsigned s_sigaction = with_signals ? 134 : 0x3FFFFF13u;
    const unsigned s_sigprocmask = with_signals ? 135 : 0x3FFFFF14u;
    const unsigned s_tgsigqueue = with_signals ? 297 : 0x3FFFFF15u;
    const unsigned s_pidfd = with_signals ? 424 : 0x3FFFFF16u;
    const unsigned s_sigreturn = (notif && with_signals) ? 139 : 0x3FFFFF17u;
    const unsigned t_openat = (g_sc_trap_mask & 0x01) ? __NR_openat : 0x3FFFFF00u;
    const unsigned t_openat2 = (g_sc_trap_mask & 0x02) ? __NR_openat2 : 0x3FFFFF01u;
    const unsigned t_readlinkat = (g_sc_trap_mask & 0x04) ? __NR_readlinkat : 0x3FFFFF02u;
    const unsigned t_faccessat = (g_sc_trap_mask & 0x08) ? __NR_faccessat : 0x3FFFFF03u;
    const unsigned t_faccessat2 = (g_sc_trap_mask & 0x10) ? __NR_faccessat2 : 0x3FFFFF04u;
    const unsigned t_newfstatat = (g_sc_trap_mask & 0x20) ? __NR_newfstatat : 0x3FFFFF05u;
    const unsigned t_unlinkat = (g_sc_trap_mask & 0x40) ? __NR_unlinkat : 0x3FFFFF06u;
    const unsigned t_pread64 = __NR_pread64;
    const unsigned t_mmap = __NR_mmap;
    const unsigned t_mprotect = __NR_mprotect;
    const unsigned t_memfd_create = __NR_memfd_create;
    uintptr_t svc = reinterpret_cast<uintptr_t>(&nv_seccomp_svc_point);
    uint32_t lo = static_cast<uint32_t>(svc & 0xffffffffu);
    uint32_t hi = static_cast<uint32_t>(svc >> 32);
    const unsigned kOutcome = notif ? SECCOMP_RET_USER_NOTIF : SECCOMP_RET_TRAP;
    const unsigned kArgsProt = offsetof(struct seccomp_data, args) + 2 * sizeof(__u64);
    const unsigned kArgsCount = kArgsProt;
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 42),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat, 19, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat2, 18, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_readlinkat, 17, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat, 16, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat2, 15, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_newfstatat, 14, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_unlinkat, 13, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_kill, 12, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tkill, 11, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgkill, 10, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigaction, 9, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigprocmask, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgsigqueue, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_pidfd, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigreturn, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_pread64, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mmap, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mprotect, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_memfd_create, 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA, 21),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 3),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo + 8, 2, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 16, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mmap, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mprotect, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_pread64, 7, 0),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsProt),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, PROT_EXEC),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 8, 7),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsProt),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, PROT_EXEC),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 5, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsCount),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x14, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x40, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    return sc_install_prog(f, sizeof(f) / sizeof(f[0]), notif, tsync, "v92");
#endif
}
