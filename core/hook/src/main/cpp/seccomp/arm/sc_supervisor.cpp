// 模块 seccomp/arm/sc_supervisor（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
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

void sc_slogf(const char* fmt, ...) {
    if (g_sc_log_fd < 0) return;
    char buf[640];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        ssize_t u = write(g_sc_log_fd, buf, n);
        (void)u;
    }
}

bool sc_tid_is_own_thread(long tid) {
    // Authoritative test: the Tgid in /proc/<tid>/status, read with
    // plain libc (the supervisor is unfiltered, so no trampoline is
    // needed). The earlier trampoline openat of /proc/self/task/<tid>
    // returned false for this process's own main thread in the
    // supervisor context (v23 misrouted its maps serve to ADDFD and
    // wedged it), so that mechanism is no longer trusted here.
    char p[64];
    snprintf(p, sizeof(p), "/proc/%ld/status", tid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return tid == static_cast<long>(getpid());
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = 0;
    const char* t = strstr(buf, "Tgid:");
    if (!t) return false;
    long tg = strtol(t + 5, nullptr, 10);
    return tg == static_cast<long>(getpid());
}

void* sc_supervisor_thread(void*) {
    while (g_sc_mode == 0) usleep(200);
    if (g_sc_mode == 2) {
        sc_watchdog_main(nullptr);
        return nullptr;
    }
    if (g_sc_mode != 1) return nullptr;
    fcntl(g_sc_listener_fd, F_SETFL, O_NONBLOCK);
    static volatile int sc_pool_spawned = 0;
    bool is_first_worker =
        __sync_bool_compare_and_swap(&sc_pool_spawned, 0, 1);
    if (is_first_worker) {
        for (int i = 1; i < 4; i++) {
            pthread_t extra;
            pthread_create(&extra, nullptr, sc_supervisor_thread,
                           nullptr);
        }
    }
    void* reqbuf = malloc(sizeof(struct seccomp_notif));
    void* respbuf = malloc(sizeof(struct seccomp_notif_resp));
    if (!reqbuf || !respbuf) return nullptr;
    static volatile unsigned sc_serve_seq = 0;
    int idle = 0;
    while (g_sc_armed) {
        if (is_first_worker) segvw_reassert();
        memset(reqbuf, 0, sizeof(struct seccomp_notif));
        if (ioctl(g_sc_listener_fd, SC_NOTIF_RECV, reqbuf) == 0) {
            struct seccomp_notif* req =
                static_cast<struct seccomp_notif*>(reqbuf);
            uint64_t id = req->id;
            unsigned seq = ++sc_serve_seq;
            if (ioctl(g_sc_listener_fd, SC_NOTIF_ID_VALID, &id) == 0) {
                struct seccomp_notif_resp* resp =
                    static_cast<struct seccomp_notif_resp*>(respbuf);
                memset(resp, 0, sizeof(struct seccomp_notif_resp));
                bool consumed = sc_serve_notif(req, resp);
                if (!consumed) {
                    uint64_t id2 = req->id;
                    if (ioctl(g_sc_listener_fd, SC_NOTIF_ID_VALID,
                              &id2) == 0) {
                        resp->id = req->id;
                        long sr = ioctl(g_sc_listener_fd,
                                        SC_NOTIF_SEND, resp);
                        if (sr != 0) {
                            sc_slogf("SENDFAIL #%u nr=%lld "
                                     "errno=%d\n",
                                     seq,
                                     (long long)req->data.nr,
                                     errno);
                        }
                    } else {
                        sc_slogf("DROP #%u nr=%lld pid=%u (died "
                                 "during serve)\n",
                                 seq, (long long)req->data.nr,
                                 req->pid);
                    }
                }
            }
        } else {
            usleep(1000);
            if (is_first_worker && (++idle % 200) == 0) {
                sc_watchdog_threads();
            }
        }
    }
    return nullptr;
}

#endif  // __aarch64__
