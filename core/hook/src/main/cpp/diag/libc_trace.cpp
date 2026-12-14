// 模块 diag/libc_trace：diag_caller / wv_read_trace / ns_libc_trace_enabled / ns_trace_libc_call / javacore_hooked_syms / javacore_unhooked_syms / ns_write_diag_line / javacore_dump_io_syms（T3 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "diag_api.h"
#include "../state/native_state.h"
#include "../log.h"
#include "../core/lib/observe_filter.h"

#include <dlfcn.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/system_properties.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_set>

void diag_caller(void* ret_addr, char* buf, size_t len) {
    Dl_info info;
    if (ret_addr != nullptr && dladdr(ret_addr, &info) && info.dli_fname != nullptr) {
        const char* base = strrchr(info.dli_fname, '/');
        snprintf(buf, len, "%s", base != nullptr ? base + 1 : info.dli_fname);
    } else {
        snprintf(buf, len, "?");
    }
}

void wv_read_trace(const char* fn, const char* path, int fd, int err, void* caller_ret) {
    if (path == nullptr) return;
    if (!nextvm::observe::path_is_observe(path, "wvprobe")) return;
    char who[128] = "?";
    diag_caller(caller_ret, who, sizeof(who));
    char line[640];
    int n = snprintf(line, sizeof(line), "%s pid=%d tid=%d fd=%d err=%d who=%s path=%s\n",
                     fn, getpid(), gettid(), fd, err, who, path);
    if (n <= 0) return;
    int f = static_cast<int>(syscall(SYS_openat, AT_FDCWD,
            "/data/user/0/com.nextvm.app/files/webview-read.log",
            O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644));
    if (f < 0) return;
    syscall(SYS_write, f, line, static_cast<size_t>(n));
    syscall(SYS_close, f);
}

bool ns_libc_trace_enabled() {
    static int cached = -1;
    if (cached < 0) {
        char v[PROP_VALUE_MAX] = {0};
        __system_property_get("debug.nextvm.libcTrace", v);
        cached = (v[0] == '1') ? 1 : 0;
    }
    return cached != 0;
}

void ns_trace_libc_call(const char* fn, int dirfd, const char* path, int flags,
                               int ret, int err, void* caller_ret,
                               const char* actual) {
    if (!ns_libc_trace_enabled() || path == nullptr) return;
    // 关键路径一次性日志（不是每次 I/O 都打）：验证 libcTrace 在产物里真的走到了。
    static bool s_active_logged = false;
    if (!s_active_logged) {
        s_active_logged = true;
        LOGI("diag/libc_trace: active (libcTrace=1)");
    }
    char who[128] = "?";
    if (caller_ret != nullptr) diag_caller(caller_ret, who, sizeof(who));
    const bool byJavacore = strstr(who, "libjavacore") != nullptr;
    // 过滤：guest 数据路径也必须记录（否则无法判断"某次 open 到底有没有被翻译"）。
    const bool interesting = byJavacore || strstr(who, "libprobe") != nullptr ||
                             strstr(path, "font") != nullptr ||
                             strstr(path, "/system/") != nullptr ||
                             strstr(path, "/apex/") != nullptr ||
                             strstr(path, "vsandbox") != nullptr ||
                             strstr(path, "external_data") != nullptr ||
                             strstr(path, "external_files") != nullptr ||
                             strstr(path, "/data/data/") != nullptr ||
                             strstr(path, "/data/user/") != nullptr;
    if (!interesting) return;
    // translated=1 表示路径被改写；actual 给出改写后的目标（诊断"翻译后是否可达"）。
    const bool translated = actual != nullptr && strcmp(actual, path) != 0;
    char line[1024];
    int n = snprintf(line, sizeof(line),
                     "%s dirfd=%d pid=%d tid=%d ret=%d err=%d flags=0x%x who=%s translated=%d "
                     "path=%s actual=%s rules=%zu\n",
                     fn, dirfd, getpid(), gettid(), ret, err, flags, who,
                     translated ? 1 : 0, path, translated ? actual : "-",
                     g_path_redirects.size());
    if (n <= 0) return;
    int f = static_cast<int>(syscall(SYS_openat, AT_FDCWD,
            "/data/user/0/com.nextvm.app/files/libc-trace.log",
            O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644));
    if (f < 0) return;
    syscall(SYS_write, f, line, static_cast<size_t>(n));
    syscall(SYS_close, f);
}

std::unordered_set<std::string>& javacore_hooked_syms() {    static std::unordered_set<std::string> s;
    return s;
}

std::unordered_set<std::string>& javacore_unhooked_syms() {
    static std::unordered_set<std::string> s;
    return s;
}

void ns_write_diag_line(const char* file, const char* line) {
    if (file == nullptr || line == nullptr) return;
    int f = static_cast<int>(syscall(SYS_openat, AT_FDCWD, file,
            O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644));
    if (f < 0) return;
    syscall(SYS_write, f, line, strlen(line));
    syscall(SYS_close, f);
}

void javacore_dump_io_syms(const char* lib_name) {
    if (lib_name == nullptr || strstr(lib_name, "libjavacore") == nullptr) return;
    static bool dumped = false;
    if (dumped) return;
    dumped = true;
    std::string hs, us;
    for (const auto& s : javacore_hooked_syms()) { if (!hs.empty()) hs += ","; hs += s; }
    for (const auto& s : javacore_unhooked_syms()) { if (!us.empty()) us += ","; us += s; }
    std::string line = "javacore PLT I/O: hooked=[" + hs + "] unhooked=[" + us + "]\n";
    ns_write_diag_line("/data/user/0/com.nextvm.app/files/libc-trace.log", line.c_str());
    LOGI("%s", line.c_str());
}
