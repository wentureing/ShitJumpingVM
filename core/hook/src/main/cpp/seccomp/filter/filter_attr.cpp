// 模块 seccomp/filter/filter_attr（T8b/T8c 从 seccomp_core.cpp 拆出，函数体逐字照搬）。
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

int sc_phdr_cb(struct dl_phdr_info* info, size_t, void*) {
    if (g_sc_module_count >= 2048) return 0;
    uintptr_t lo = ~static_cast<uintptr_t>(0), hi = 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr)& p = info->dlpi_phdr[i];
        if (p.p_type != PT_LOAD) continue;
        uintptr_t s = info->dlpi_addr + p.p_vaddr;
        uintptr_t e = s + p.p_memsz;
        if (s < lo) lo = s;
        if (e > hi) hi = e;
    }
    if (hi == 0) return 0;
    ScModule& m = g_sc_modules[g_sc_module_count];
    m.lo = lo;
    m.hi = hi;
    const char* n = (info->dlpi_name && info->dlpi_name[0]) ? info->dlpi_name : "[exe]";
    const char* base = n;
    for (const char* p = n; *p; p++) if (*p == '/') base = p + 1;
    size_t i = 0;
    for (; base[i] && i < sizeof(m.name) - 1; i++) m.name[i] = base[i];
    m.name[i] = 0;
    g_sc_module_count++;
    return 0;
}

const ScModule* sc_find(uintptr_t pc) {
    int count = g_sc_module_count;
    for (int i = 0; i < count; i++) {
        if (pc >= g_sc_modules[i].lo && pc < g_sc_modules[i].hi) return &g_sc_modules[i];
    }
    return nullptr;
}

const char* sc_strstr(const char* hay, const char* needle) {
    if (!*needle) return hay;
    for (const char* h = hay; *h; h++) {
        const char* a = h;
        const char* b = needle;
        while (*a && *b && *a == *b) { a++; b++; }
        if (!*b) return h;
    }
    return nullptr;
}

bool sc_streq(const char* a, const char* b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

void sc_app(char* buf, int& len, int cap, const char* s) {
    while (*s && len < cap - 1) buf[len++] = *s++;
}

void sc_app_dec(char* buf, int& len, int cap, long v) {
    unsigned long long u;
    if (v < 0) {
        if (len < cap - 1) buf[len++] = '-';
        u = static_cast<unsigned long long>(-(v + 1)) + 1;
    } else {
        u = static_cast<unsigned long long>(v);
    }
    char t[24];
    int n = 0;
    if (u == 0) t[n++] = '0';
    while (u) { t[n++] = static_cast<char>('0' + (u % 10)); u /= 10; }
    while (n > 0 && len < cap - 1) buf[len++] = t[--n];
}

void sc_app_hex(char* buf, int& len, int cap, unsigned long long v) {
    char t[20];
    int n = 0;
    if (v == 0) t[n++] = '0';
    while (v) {
        int d = static_cast<int>(v & 15);
        t[n++] = static_cast<char>(d < 10 ? '0' + d : 'a' + d - 10);
        v >>= 4;
    }
    while (n > 0 && len < cap - 1) buf[len++] = t[--n];
}

void sc_write_diag(long nr, const ScModule* mod, uintptr_t pc,
                   const char* path, long dirfd) {
    int fd = g_sc_log_fd;
    if (fd < 0) return;
    char buf[512];
    int len = 0;
    const int cap = static_cast<int>(sizeof(buf));
    sc_app(buf, len, cap, "SC");
    sc_app_dec(buf, len, cap, nr);
    sc_app(buf, len, cap, " tid=");
    sc_app_dec(buf, len, cap, nv_seccomp_svc(__NR_gettid, 0, 0, 0, 0));
    sc_app(buf, len, cap, " by=");
    if (mod) {
        sc_app(buf, len, cap, mod->name);
        sc_app(buf, len, cap, "+0x");
        sc_app_hex(buf, len, cap, pc - mod->lo);
    } else {
        sc_app(buf, len, cap, "?@0x");
        sc_app_hex(buf, len, cap, pc);
    }
    sc_app(buf, len, cap, " dirfd=");
    sc_app_dec(buf, len, cap, dirfd);
    sc_app(buf, len, cap, " path=");
    sc_app(buf, len, cap, path);
    sc_app(buf, len, cap, "\n");
    buf[len] = 0;
    nv_seccomp_svc(__NR_write, fd, reinterpret_cast<long>(buf), len, 0);
}

bool sc_is_trapped_nr(long nr) {
    return nr == __NR_openat || nr == __NR_openat2 || nr == __NR_readlinkat ||
           nr == __NR_faccessat || nr == __NR_faccessat2 || nr == __NR_newfstatat ||
           nr == __NR_unlinkat ||
           nr == 130 || nr == 131 || nr == 134 || nr == 135;
}

bool sc_is_own_apk_path(const char* p) {
    if (p == nullptr) return false;
    if (!sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity")) {
        return false;
    }
    if (!sc_strstr(p, "/files/virtual/apks/")) return false;
    if (!sc_strstr(p, "com.greenpoint.android.mc10086.activity")) {
        return false;
    }
    int len = 0;
    while (p[len]) len++;
    return len >= 4 && sc_streq(p + len - 4, ".apk");
}

bool sc_is_v83_open_path(const char* p) {
    if (p == nullptr) return false;
    if (!sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity")) {
        return false;
    }
    return sc_strstr(p, "dexvmp") != nullptr ||
           sc_strstr(p, "dexjni") != nullptr ||
           sc_strstr(p, "DexHelper") != nullptr;
}

bool sc_is_v84_lib_path(const char* p) {
    if (p == nullptr) return false;
    if (!sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity")) {
        return false;
    }
    if (sc_strstr(p, "/lib/") == nullptr) return false;
    return sc_strstr(p, "/files/virtual/") != nullptr ||
           sc_strstr(p, "/data/app/") != nullptr;
}

#endif  // __aarch64__
