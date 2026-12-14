// 模块 seccomp/segvw/segvw（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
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

struct SegvwKAct {
    unsigned long handler;
    unsigned long flags;
    unsigned long restorer;
    unsigned long mask;
};

const int kSegvwSigs[3] = {SIGSEGV, SIGBUS, SIGILL};

long segvw_raw_sigaction(int sig, const SegvwKAct* act,
                                SegvwKAct* old) {
    return nv_seccomp_svc(__NR_rt_sigaction, sig,
                          reinterpret_cast<long>(act),
                          reinterpret_cast<long>(old), 8);
}

void segvw_raw_query(int sig, SegvwKAct* old) {
    memset(old, 0, sizeof(*old));
    segvw_raw_sigaction(sig, nullptr, old);
}

void segvw_record_saved(int idx, const struct sigaction& sa) {
    SegvwSlot& s = g_segvw[idx];
    s.saved = sa;
    s.saved_valid = 1;
    s.saved_kh = (sa.sa_flags & SA_SIGINFO)
                     ? reinterpret_cast<unsigned long>(
                           reinterpret_cast<void*>(sa.sa_sigaction))
                     : reinterpret_cast<unsigned long>(
                           reinterpret_cast<void*>(sa.sa_handler));
    s.saved_kf = static_cast<unsigned long>(sa.sa_flags);
    unsigned long m = 0;
    for (int sgn = 1; sgn <= 64; sgn++) {
        if (sigismember(&sa.sa_mask, sgn) == 1) {
            m |= (1UL << (sgn - 1));
        }
    }
    s.saved_km = m;
    s.saved_k_valid = 1;
}

int segvw_index(int sig) {
    for (int i = 0; i < 3; i++) {
        if (kSegvwSigs[i] == sig) return i;
    }
    return -1;
}

long segvw_read_maps() {
    static const char kSelfMaps[] = "/proc/self/maps";
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(kSelfMaps), 0, 0);
    if (fd < 0) return -1;
    long total = 0;
    const long cap = static_cast<long>(sizeof(g_segvw_maps));
    while (total < cap) {
        long n = nv_seccomp_svc(__NR_read, fd,
                                 reinterpret_cast<long>(
                                     g_segvw_maps + total),
                                 cap - total, 0);
        if (n <= 0) break;
        total += n;
    }
    nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
    return total;
}

bool segvw_resolve(const char* buf, long n,
                          unsigned long long addr,
                          unsigned long long* base_out,
                          char* path_out, int pcap) {
    long pos = 0;
    while (pos < n) {
        long eol = pos;
        while (eol < n && buf[eol] != '\n') eol++;
        unsigned long long st = 0, en = 0;
        long i = pos;
        bool ok = true;
        for (; i < eol && buf[i] != '-'; i++) {
            char c = buf[i];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else { ok = false; break; }
            st = (st << 4) | static_cast<unsigned long long>(d);
        }
        if (ok) {
            for (i++; i < eol && buf[i] != ' '; i++) {
                char c = buf[i];
                int d;
                if (c >= '0' && c <= '9') d = c - '0';
                else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
                else { ok = false; break; }
                en = (en << 4) | static_cast<unsigned long long>(d);
            }
        }
        if (ok && addr >= st && addr < en) {
            long ps = -1;
            for (long j = pos; j < eol; j++) {
                if (buf[j] == '/') { ps = j; break; }
            }
            int o = 0;
            if (ps >= 0) {
                while (ps < eol && o < pcap - 1) {
                    path_out[o++] = buf[ps++];
                }
            }
            path_out[o] = 0;
            *base_out = st;
            return true;
        }
        pos = eol + 1;
    }
    return false;
}

void segvw_append_resolved(char* line, int& len, int cap,
                                  const char* tag,
                                  const char* maps, long total,
                                  unsigned long long addr) {
    unsigned long long base = 0;
    char path[256];
    if (segvw_resolve(maps, total, addr, &base, path,
                      static_cast<int>(sizeof(path)))) {
        sc_app(line, len, cap, tag);
        sc_app(line, len, cap, path);
        sc_app(line, len, cap, "+0x");
        sc_app_hex(line, len, cap, addr - base);
    }
}

bool segvw_line_at(const char* buf, long n,
                          unsigned long long addr, int which,
                          char* out, int ocap) {
    long pos = 0;
    long prev_start = -1;
    long hit_start = -1, hit_end = -1;
    while (pos < n) {
        long eol = pos;
        while (eol < n && buf[eol] != '\n') eol++;
        unsigned long long st = 0, en = 0;
        long i = pos;
        bool ok = true;
        for (; i < eol && buf[i] != '-'; i++) {
            char c = buf[i];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else { ok = false; break; }
            st = (st << 4) | static_cast<unsigned long long>(d);
        }
        if (ok) {
            for (i++; i < eol && buf[i] != ' '; i++) {
                char c = buf[i];
                int d;
                if (c >= '0' && c <= '9') d = c - '0';
                else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
                else { ok = false; break; }
                en = (en << 4) | static_cast<unsigned long long>(d);
            }
        }
        if (ok && addr >= st && addr < en) {
            hit_start = pos;
            hit_end = eol;
            break;
        }
        prev_start = pos;
        pos = eol + 1;
    }
    if (hit_start < 0) return false;
    long from = -1, to = -1;
    if (which == 0) {
        from = hit_start;
        to = hit_end;
    } else if (which < 0) {
        if (prev_start < 0) return false;
        from = prev_start;
        to = hit_start - 1;  // exclude the '\n' between the lines
        if (to < from) return false;
    } else {
        from = hit_end + 1;
        if (from >= n) return false;
        to = from;
        while (to < n && buf[to] != '\n') to++;
    }
    int o = 0;
    while (from < to && o < ocap - 1) out[o++] = buf[from++];
    out[o] = 0;
    return o > 0;
}

void segvw_read_comm(char* out, int ocap) {
    static const char kComm[] = "/proc/thread-self/comm";
    out[0] = 0;
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(kComm), 0, 0);
    if (fd < 0) return;
    long n = nv_seccomp_svc(__NR_read, fd,
                             reinterpret_cast<long>(out), ocap - 1, 0);
    nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
    if (n < 0) n = 0;
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) n--;
    out[n] = 0;
}

void segvw_handler(int sig, siginfo_t* si, void* uct) {
    int idx = segvw_index(sig);
    if (idx < 0) return;
    SegvwSlot& slot = g_segvw[idx];
    ucontext_t* uc = static_cast<ucontext_t*>(uct);
    unsigned long long pc = uc ? uc->uc_mcontext.pc : 0;
    unsigned long long lr = uc ? uc->uc_mcontext.regs[30] : 0;
    unsigned long long fault =
        si ? reinterpret_cast<unsigned long long>(si->si_addr) : 0;
    long tid = nv_seccomp_svc(__NR_gettid, 0, 0, 0, 0);
    // v71: in raw mode, a SIGSEGV with si_code SEGV_MAPERR and a
    // fault address in the null page is ART's everyday implicit
    // null-check traffic (launch93: every captured fault was this
    // class; libsigchain's claimed-signal machinery exists to turn
    // them into Java exceptions). Benign faults are not logged —
    // they fire constantly in a healthy process.
    bool benign = g_segvw_raw_mode && sig == SIGSEGV && si != nullptr &&
                  si->si_code == SEGV_MAPERR && fault < 0x10000ULL;
    if (slot.last_pc == pc && slot.last_tid == tid) {
        slot.repeats++;
    } else {
        slot.last_pc = pc;
        slot.last_tid = tid;
        slot.repeats = 1;
    }
    if (!g_segvw_in_handler && !benign) {
        g_segvw_in_handler = 1;
        char line[1600];
        int len = 0;
        const int cap = static_cast<int>(sizeof(line));
        sc_app(line, len, cap, "SEGVW sig=");
        sc_app_dec(line, len, cap, sig);
        sc_app(line, len, cap, " code=");
        sc_app_dec(line, len, cap, si ? si->si_code : 0);
        sc_app(line, len, cap, " tid=");
        sc_app_dec(line, len, cap, tid);
        sc_app(line, len, cap, " fault=0x");
        sc_app_hex(line, len, cap, fault);
        sc_app(line, len, cap, " pc=0x");
        sc_app_hex(line, len, cap, pc);
        sc_app(line, len, cap, " lr=0x");
        sc_app_hex(line, len, cap, lr);
        long total = segvw_read_maps();
        if (total > 0) {
            segvw_append_resolved(line, len, cap, " pc_in=",
                                  g_segvw_maps, total, pc);
            segvw_append_resolved(line, len, cap, " lr_in=",
                                  g_segvw_maps, total, lr);
            if (fault) {
                segvw_append_resolved(line, len, cap, " fault_in=",
                                      g_segvw_maps, total, fault);
            }
        }
        sc_app(line, len, cap, "\n");
        line[len] = 0;
        if (g_sc_log_fd >= 0) {
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(line), len, 0);
        }
        // v67 witness++: argument registers + faulting thread name
        // (SEGVW2) and the RAW maps lines for fault and PC with the
        // fault line's neighbours (SEGVW3) — launch89 showed the
        // path-only resolution throws away exactly the facts that
        // name the mapping (perms, inode, bracket name, guards).
        if (g_sc_log_fd >= 0) {
            char l2[1200];
            int len2 = 0;
            const int cap2 = static_cast<int>(sizeof(l2));
            sc_app(l2, len2, cap2, "SEGVW2 tid=");
            sc_app_dec(l2, len2, cap2, tid);
            sc_app(l2, len2, cap2, " comm=");
            char comm[64];
            segvw_read_comm(comm, static_cast<int>(sizeof(comm)));
            sc_app(l2, len2, cap2, comm[0] ? comm : "?");
            if (uc) {
                for (int r = 0; r < 8; r++) {
                    sc_app(l2, len2, cap2, " x");
                    sc_app_dec(l2, len2, cap2, r);
                    sc_app(l2, len2, cap2, "=0x");
                    sc_app_hex(l2, len2, cap2,
                               uc->uc_mcontext.regs[r]);
                }
                sc_app(l2, len2, cap2, " sp=0x");
                sc_app_hex(l2, len2, cap2, uc->uc_mcontext.sp);
            }
            sc_app(l2, len2, cap2, "\n");
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(l2), len2, 0);
            if (total > 0) {
                struct SegvwRow {
                    const char* tag;
                    unsigned long long a;
                    int w;
                };
                const SegvwRow rows[4] = {
                    {"SEGVW3 F=", fault, 0},
                    {"SEGVW3 F-=", fault, -1},
                    {"SEGVW3 F+=", fault, 1},
                    {"SEGVW3 P=", pc, 0},
                };
                for (int k = 0; k < 4; k++) {
                    if (k < 3 && fault == 0) continue;
                    char raw[232];
                    if (!segvw_line_at(g_segvw_maps, total, rows[k].a,
                                       rows[k].w, raw,
                                       static_cast<int>(sizeof(raw)))) {
                        continue;
                    }
                    char l3[320];
                    int len3 = 0;
                    const int cap3 = static_cast<int>(sizeof(l3));
                    sc_app(l3, len3, cap3, rows[k].tag);
                    sc_app(l3, len3, cap3, raw);
                    sc_app(l3, len3, cap3, "\n");
                    nv_seccomp_svc(__NR_write, g_sc_log_fd,
                                   reinterpret_cast<long>(l3), len3, 0);
                }
            }
        }
        g_segvw_in_handler = 0;
    }
    if (g_segvw_raw_mode) {
        // v71 step-aside (replaces chaining in raw mode). launch93
        // proved the v70 chain arrangement kills the guest: calling
        // the chain dispatcher as a plain function does not resolve
        // ART's implicit-check faults (they re-fault identically),
        // and the libc sigaction() calls below — restoring `saved`,
        // the DFL repeat guard — pass through libsigchain's
        // interposition, which logs a stack and sets SIGSEGV to
        // SIG_DFL; the next benign fault is then fatal. So: make NO
        // libc call here. Raw-install the saved disposition (the
        // chain dispatcher, pre-translated at record time) into the
        // kernel seat and return; the re-executed fault reaches the
        // dispatcher as a genuine kernel-invoked handler, which
        // converts benign faults to Java exceptions and sends real
        // ones down the normal debuggerd path (already logged
        // above unless benign). segvw_reassert re-arms the witness
        // after a grace delay. With no saved recorded, the zeroed
        // act installs SIG_DFL — a real fault keeps its stock
        // outcome instead of looping.
        SegvwKAct k;
        memset(&k, 0, sizeof(k));
        if (slot.saved_k_valid) {
            k.handler = slot.saved_kh;
            k.flags = slot.saved_kf;
            k.mask = slot.saved_km;
        }
        segvw_raw_sigaction(sig, &k, nullptr);
        struct timespec ts;
        memset(&ts, 0, sizeof(ts));
        nv_seccomp_svc(__NR_clock_gettime, CLOCK_MONOTONIC,
                       reinterpret_cast<long>(&ts), 0, 0);
        g_segvw_last_stepaside_ms =
            ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
        g_segvw_stepaside_pending[idx] = 1;
        return;
    }
    // Chain: invoke the previously registered handler ourselves
    // (function case), then restore its disposition and return so
    // an unhandled fault re-delivers exactly as it would have
    // without the witness. Repeat guard: 3rd identical entry goes
    // straight to SIG_DFL.
    struct sigaction saved;
    bool have_saved = slot.saved_valid != 0;
    if (have_saved) saved = slot.saved;
    if (slot.repeats >= 3) {
        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        sigaction(sig, &dfl, nullptr);
        return;
    }
    if (have_saved) {
        void* h = (saved.sa_flags & SA_SIGINFO)
                      ? reinterpret_cast<void*>(saved.sa_sigaction)
                      : reinterpret_cast<void*>(saved.sa_handler);
        if (h != nullptr && h != reinterpret_cast<void*>(&segvw_handler) &&
            saved.sa_handler != SIG_DFL &&
            saved.sa_handler != SIG_IGN) {
            if (saved.sa_flags & SA_SIGINFO) {
                saved.sa_sigaction(sig, si, uct);
            } else {
                saved.sa_handler(sig);
            }
        }
        sigaction(sig, &saved, nullptr);
    } else {
        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        sigaction(sig, &dfl, nullptr);
    }
}

void segvw_install_one(int idx, bool log_it) {
    int sig = kSegvwSigs[idx];
    struct sigaction cur;
    memset(&cur, 0, sizeof(cur));
    if (sigaction(sig, nullptr, &cur) == 0) {
        segvw_record_saved(idx, cur);
    }
    if (g_segvw_raw_mode) {
        // v70: raw install — the witness takes the kernel seat
        // itself (chaining still goes to the libc-view `saved`
        // disposition recorded above).
        SegvwKAct k;
        memset(&k, 0, sizeof(k));
        k.handler =
            reinterpret_cast<unsigned long>(&segvw_handler);
        k.flags = SA_SIGINFO | SA_ONSTACK;
        segvw_raw_sigaction(sig, &k, nullptr);
    } else {
        struct sigaction ours;
        memset(&ours, 0, sizeof(ours));
        ours.sa_sigaction = &segvw_handler;
        sigemptyset(&ours.sa_mask);
        ours.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigaction(sig, &ours, nullptr);
    }
    if (log_it && g_sc_log_fd >= 0) {
        char line[256];
        int len = 0;
        const int cap = static_cast<int>(sizeof(line));
        sc_app(line, len, cap, "SEGVW armed sig=");
        sc_app_dec(line, len, cap, sig);
        sc_app(line, len, cap, " prev=0x");
        void* prev = (cur.sa_flags & SA_SIGINFO)
                         ? reinterpret_cast<void*>(cur.sa_sigaction)
                         : reinterpret_cast<void*>(cur.sa_handler);
        sc_app_hex(line, len, cap,
                   reinterpret_cast<unsigned long long>(prev));
        sc_app(line, len, cap, "\n");
        line[len] = 0;
        ssize_t u = write(g_sc_log_fd, line, len);
        (void)u;
    }
}

void segvw_install() {
    // v75: raw-seat mode OFF again (latched 0 for every guest,
    // exactly the v72 seat configuration) — the ONLY change vs
    // v74. Everything else stays: the emutls tid-slot guards, the
    // v74 svc-jump tid fetch, NS134 swallow, all logging; the
    // v70/v71 raw code stays in-tree dormant. Rationale: launch97
    // (v74 = v73 seat + svc tid) cleared the enumeration phase
    // 4/4 (the gettid recursion is gone) but all four guests then
    // died before the consent click from ART JIT implicit null
    // checks (fault=0) delivered fatally — launch94's killer B,
    // 4/4 under the raw seat, while the step-aside demonstrably
    // worked several times per run (rearm counts 1-5). Under the
    // v69 libc seat this phase passed repeatedly and the guest
    // reached consent + ZWRisk load. Pre-registered reading for
    // launch98: if startup AND the post-consent phase both hold,
    // killer A (emutls, fixed in v72/v74) retroactively explains
    // the launch89-92 deaths; if the post-consent death recurs
    // with no SEGVW fault and no tombstone, witness design is
    // revisited with that data.
    g_segvw_raw_mode = 0;
    static unsigned char altstack_mem[128 * 1024];
    stack_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = altstack_mem;
    ss.ss_size = sizeof(altstack_mem);
    ss.ss_flags = 0;
    sigaltstack(&ss, nullptr);
    for (int i = 0; i < 3; i++) segvw_install_one(i, true);
    g_segvw_armed = 1;
}

void segvw_reassert() {
    if (!g_segvw_armed) return;
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    nv_seccomp_svc(__NR_clock_gettime, CLOCK_MONOTONIC,
                   reinterpret_cast<long>(&ts), 0, 0);
    long now = ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
    if (now - g_segvw_last_check_ms < 50) return;
    g_segvw_last_check_ms = now;
    if (g_segvw_raw_mode) {
        // v70: poll the TRUE kernel disposition (the libc query
        // below reads libsigchain's registry and cannot see raw
        // displacement). Adopt a displacer as the chain target and
        // re-seat the witness raw.
        for (int i = 0; i < 3; i++) {
            int sig = kSegvwSigs[i];
            SegvwKAct cur;
            segvw_raw_query(sig, &cur);
            if (cur.handler ==
                reinterpret_cast<unsigned long>(&segvw_handler)) {
                continue;
            }
            // v71: the handler may have stepped aside to the saved
            // disposition on purpose. Give the dispatcher a grace
            // window to consume the re-delivered fault, then re-arm
            // quietly — the saved target is unchanged and this is
            // not a displacement.
            if (g_segvw_stepaside_pending[i] &&
                g_segvw[i].saved_k_valid &&
                cur.handler == g_segvw[i].saved_kh) {
                if (now - g_segvw_last_stepaside_ms < 300) continue;
                g_segvw_stepaside_pending[i] = 0;
                sc_slogf("SEGVW rearm sig=%d (stepaside)\n", sig);
                SegvwKAct k;
                memset(&k, 0, sizeof(k));
                k.handler =
                    reinterpret_cast<unsigned long>(&segvw_handler);
                k.flags = SA_SIGINFO | SA_ONSTACK;
                segvw_raw_sigaction(sig, &k, nullptr);
                continue;
            }
            struct sigaction nv;
            memset(&nv, 0, sizeof(nv));
            nv.sa_flags = static_cast<int>(cur.flags);
            if (cur.flags & SA_SIGINFO) {
                nv.sa_sigaction =
                    reinterpret_cast<void (*)(int, siginfo_t*,
                                              void*)>(cur.handler);
            } else {
                nv.sa_handler =
                    reinterpret_cast<void (*)(int)>(cur.handler);
            }
            sigemptyset(&nv.sa_mask);
            for (int s = 1; s <= 64; s++) {
                if (cur.mask & (1UL << (s - 1))) {
                    sigaddset(&nv.sa_mask, s);
                }
            }
            segvw_record_saved(i, nv);
            sc_slogf("SEGVW displaced sig=%d by=0x%lx (raw seat)\n",
                     sig, cur.handler);
            SegvwKAct k;
            memset(&k, 0, sizeof(k));
            k.handler =
                reinterpret_cast<unsigned long>(&segvw_handler);
            k.flags = SA_SIGINFO | SA_ONSTACK;
            segvw_raw_sigaction(sig, &k, nullptr);
        }
        return;
    }
    for (int i = 0; i < 3; i++) {
        int sig = kSegvwSigs[i];
        struct sigaction cur;
        memset(&cur, 0, sizeof(cur));
        if (sigaction(sig, nullptr, &cur) != 0) continue;
        void* curh = (cur.sa_flags & SA_SIGINFO)
                         ? reinterpret_cast<void*>(cur.sa_sigaction)
                         : reinterpret_cast<void*>(cur.sa_handler);
        if (curh == reinterpret_cast<void*>(&segvw_handler)) {
            continue;
        }
        segvw_record_saved(i, cur);
        if (g_sc_log_fd >= 0) {
            char line[1200];
            int len = 0;
            const int cap = static_cast<int>(sizeof(line));
            sc_app(line, len, cap, "SEGVW displaced sig=");
            sc_app_dec(line, len, cap, sig);
            sc_app(line, len, cap, " by=0x");
            sc_app_hex(line, len, cap,
                       reinterpret_cast<unsigned long long>(curh));
            long total = segvw_read_maps();
            if (total > 0 && curh != nullptr) {
                segvw_append_resolved(
                    line, len, cap, " in=", g_segvw_maps, total,
                    reinterpret_cast<unsigned long long>(curh));
            }
            sc_app(line, len, cap, "\n");
            line[len] = 0;
            ssize_t u = write(g_sc_log_fd, line, len);
            (void)u;
        }
        struct sigaction ours;
        memset(&ours, 0, sizeof(ours));
        ours.sa_sigaction = &segvw_handler;
        sigemptyset(&ours.sa_mask);
        ours.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigaction(sig, &ours, nullptr);
    }
}

#endif  // __aarch64__
