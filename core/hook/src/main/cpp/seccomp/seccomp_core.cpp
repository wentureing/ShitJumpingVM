// 模块 seccomp/seccomp_core：seccomp 子系统（T8a 从 native-hook.cpp 整段搬出；原样照搬，含 #if/#endif）。
// T8b/T8c 将在 seccomp/ 内进一步拆成 filter/ handler/ arm/ segvw/ notify/ 三级目录。
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2
#include "seccomp_api.h"
#include "../state/native_state.h"
#include "../log.h"
#include "../diag/diag_api.h"
#include "../hooks/hooks_api.h"
#include "../path/path_api.h"
#include "../procspoof/procspoof_api.h"
#include "../core/path/path_rules.h"
#include "../core/path/path_spoof.h"
#include "../core/proc/maps_line.h"
#include "../core/proc/proc_spoof.h"
#include "../core/lib/lib_filter.h"
#include "../core/diag/diag_ring.h"

#include <signal.h>
#include <ucontext.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <dlfcn.h>
#include <link.h>
#include <elf.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdarg>
#include <string>
#include <atomic>
#include <mutex>
#include <time.h>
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

namespace mapsline = nextvm::mapsline;

/**
 * =====================================================================
 * Seccomp raw-syscall diagnostic
 * =====================================================================
 * Every /proc fake the GOT hooks serve sits behind libc. A library
 * that issues svc instructions directly (a standard anti-hook
 * technique for strong packers) never touches libc and always sees
 * the REAL /proc — which would perfectly explain why no amount of
 * read-path spoofing changed the SecNeo outcome.
 *
 * This installs a seccomp filter that TRAPs the path-bearing
 * syscalls (openat, openat2, readlinkat, faccessat, faccessat2,
 * newfstatat) process-wide. A SIGSYS handler attributes each trap to
 * the loaded module containing the svc PC, logs the interesting ones
 * (any /proc path, any call from a packer library, any unattributed
 * PC) to a diag file, then EMULATES the call unchanged through a
 * one-instruction trampoline — the only IP the filter lets through
 * for these numbers — and resumes the thread. Diagnostic only: no
 * result is ever altered. The handler uses no libc calls (manual
 * formatting, trampoline write), so it is safe on any thread.
 * =====================================================================
 */
#include <signal.h>
#include <ucontext.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>

#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64 0xC00000B7
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC 1
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 0
#endif
#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif

#if defined(__aarch64__)
// The trampoline: the only svc the filter allows for trapped numbers.
// x0 = nr, x1..x4 = syscall args (C calling convention); the asm
// shuffles them into syscall registers. nv_seccomp_svc_point is the
// exact address of the svc instruction, baked into the BPF program.
__asm__(
    ".text\n"
    ".globl nv_seccomp_svc\n"
    ".type nv_seccomp_svc, %function\n"
    "nv_seccomp_svc:\n"
    "    mov x8, x0\n"
    "    mov x0, x1\n"
    "    mov x1, x2\n"
    "    mov x2, x3\n"
    "    mov x3, x4\n"
    ".globl nv_seccomp_svc_point\n"
    "nv_seccomp_svc_point:\n"
    "    svc #0\n"
    "    ret\n");
extern "C" long nv_seccomp_svc(long nr, long a0, long a1, long a2, long a3);
extern "C" char nv_seccomp_svc_point;

#endif  // __aarch64__
