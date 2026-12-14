// 模块 hooks/loader_hooks（T5 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "hooks_api.h"
#include "../state/native_state.h"
#include "../diag/diag_api.h"
#include "../install/install_api.h"
#include "../path/path_api.h"
#include "../log.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <dlfcn.h>
#include <link.h>

#ifndef RTLD_DI_LINKMAP
#define RTLD_DI_LINKMAP 2
#endif

typedef int (*DiDlinfoFn)(void* handle, int request, void* info);

DiDlinfoFn resolve_dlinfo() {
    static DiDlinfoFn fn = reinterpret_cast<DiDlinfoFn>(dlsym(RTLD_DEFAULT, "dlinfo"));
    return fn;
}

void diag_probe_dlinfo(void* handle, const char* filename) {
    if (handle == nullptr || filename == nullptr) return;
    const bool interesting = strstr(filename, "/data/app/") != nullptr ||
                             strstr(filename, "/virtual/") != nullptr ||
                             strstr(filename, "libprobe") != nullptr;
    if (!interesting) return;
    if (g_dlinfo_probe.fetch_add(1, std::memory_order_relaxed) >= 24) return;

    char line[512];
    DiDlinfoFn fn = resolve_dlinfo();
    if (fn == nullptr) {
        snprintf(line, sizeof(line), "dlinfo-probe UNAVAILABLE file=%s\n", filename);
        ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        return;
    }
    struct link_map* lm = nullptr;
    if (fn(handle, RTLD_DI_LINKMAP, static_cast<void*>(&lm)) == 0 && lm != nullptr) {
        snprintf(line, sizeof(line), "dlinfo-probe ok file=%s base=0x%llx name=%s\n",
                 filename,
                 static_cast<unsigned long long>(static_cast<uintptr_t>(lm->l_addr)),
                 lm->l_name != nullptr ? lm->l_name : "(null)");
    } else {
        snprintf(line, sizeof(line), "dlinfo-probe FAILED file=%s errno=%d\n", filename, errno);
    }
    ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
}

void* hooked_dlopen(const char* filename, int flags) {
    // v141 probe: log every dlopen for the CM guest, before AND after.
    // The v140 SIGSEGV happens INSIDE real_dlopen (the .so's init), so
    // the last enter line without a matching exit line IS the crashing
    // .so. CM-gated via g_spoofed_package_name (same gate as v57).
    const bool v141 = (g_spoofed_package_name ==
                       "com.greenpoint.android.mc10086.activity");
    if (v141) {
        std::string redir = redirect_path(filename);
        LOGI("v141 dlopen enter file=%s redir=%s",
             filename != nullptr ? filename : "(null)",
             redir.empty() ? "-" : redir.c_str());
    }
    void* handle = real_dlopen != nullptr ? real_dlopen(filename, flags) : nullptr;
    if (v141) {
        LOGI("v141 dlopen exit file=%s handle=%p",
             filename != nullptr ? filename : "(null)", handle);
    }
    if (handle != nullptr) {
        diag_probe_dlinfo(handle, filename);   // v150-步骤0：验证 dlinfo 可用性
        if (g_load_monitor.load(std::memory_order_relaxed)) {
            char line[384];
            char who[96] = "?";
            diag_caller(__builtin_return_address(0), who, sizeof(who));
            snprintf(line, sizeof(line),
                     "load monitor hit exit=dlopen file=%s who=%s\n",
                     filename != nullptr ? filename : "(null)", who);
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        }
        // F1+F2：优先在返回点**同步** patch 刚加载的这一个库。
        // 注意不能再用 should_request_pass_for 门控：dlopen 的 filename 常是相对名
        // （libfoo.so），classify_lib 拿不到路径会判 kSkip，把同步路径整条挡掉。
        // 判断交给 patch_just_loaded 内部（尾匹配定位 + patch_library_got 的完整过滤链）。
        if (is_graphics_load(filename)) {
            char gline[256];
            snprintf(gline, sizeof(gline),
                     "load monitor skip graphics: %s\n",
                     filename != nullptr ? filename : "(null)");
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", gline);
        } else if (filename != nullptr && filename[0] != '\0') {
            // 只有"拿不到锁"才投异步；kNotFound 多为 dex/已 patch，投异步纯浪费
            if (patch_just_loaded(filename) == JustLoadedResult::kLocked) request_patch_pass();
        }
    }
    return handle;
}

void* hooked_android_dlopen_ext(const char* filename, int flags,
                                       const android_dlextinfo* extinfo) {
    // v141 probe: same enter/exit logging as hooked_dlopen. This is the
    // entry point the native loader uses for System.loadLibrary, so it
    // is the one the v140 crash path goes through.
    const bool v141 = (g_spoofed_package_name ==
                       "com.greenpoint.android.mc10086.activity");
    if (v141) {
        std::string redir = redirect_path(filename);
        LOGI("v141 dlopen_ext enter file=%s redir=%s",
             filename != nullptr ? filename : "(null)",
             redir.empty() ? "-" : redir.c_str());
    }
    void* handle = real_android_dlopen_ext != nullptr
        ? real_android_dlopen_ext(filename, flags, extinfo) : nullptr;
    if (v141) {
        LOGI("v141 dlopen_ext exit file=%s handle=%p",
             filename != nullptr ? filename : "(null)", handle);
    }
    if (handle != nullptr) {
        diag_probe_dlinfo(handle, filename);   // v150-步骤0：验证 dlinfo 可用性
        // 观测：这次加载是否经由我们 patch 的加载入口被接住（M1/M2 生效的直接证据）
        if (g_load_monitor.load(std::memory_order_relaxed)) {
            char line[384];
            char who[96] = "?";
            diag_caller(__builtin_return_address(0), who, sizeof(who));
            snprintf(line, sizeof(line),
                     "load monitor hit exit=android_dlopen_ext file=%s who=%s\n",
                     filename != nullptr ? filename : "(null)", who);
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        }
        if (is_graphics_load(filename)) {
            char gline[256];
            snprintf(gline, sizeof(gline), "load monitor skip graphics: %s\n",
                     filename != nullptr ? filename : "(null)");
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", gline);
        } else if (filename != nullptr && filename[0] != '\0') {
            if (patch_just_loaded(filename) == JustLoadedResult::kLocked) request_patch_pass();
        }
    }
    return handle;
}

void* hooked_loader_android_dlopen_ext(
    const char* filename, int flags, const android_dlextinfo* extinfo,
    const void* caller_addr) {
    if (real_loader_android_dlopen_ext == nullptr) {
        real_loader_android_dlopen_ext =
            (orig_loader_android_dlopen_ext_t)dlsym(
                RTLD_DEFAULT, "__loader_android_dlopen_ext");
        if (real_loader_android_dlopen_ext == nullptr) {
            // 极端情况：符号不存在时保持原语义不可用（不吞调用）
            return nullptr;
        }
    }
    void* handle = real_loader_android_dlopen_ext(filename, flags, extinfo, caller_addr);
    if (handle != nullptr) {
        diag_probe_dlinfo(handle, filename);   // v150-步骤0：验证 dlinfo 可用性
        if (g_load_monitor.load(std::memory_order_relaxed)) {
            char line[384];
            char who[96] = "?";
            diag_caller(caller_addr != nullptr ? const_cast<void*>(caller_addr)
                                               : __builtin_return_address(0),
                        who, sizeof(who));
            snprintf(line, sizeof(line),
                     "load monitor hit exit=__loader_android_dlopen_ext file=%s who=%s\n",
                     filename != nullptr ? filename : "(null)", who);
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        }
        if (is_graphics_load(filename)) {
            char gline[256];
            snprintf(gline, sizeof(gline), "load monitor skip graphics: %s\n",
                     filename != nullptr ? filename : "(null)");
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", gline);
        } else if (filename != nullptr && filename[0] != '\0') {
            if (patch_just_loaded(filename) == JustLoadedResult::kLocked) request_patch_pass();
        }
    }
    return handle;
}

int hooked_dl_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t, void*),
                                  void* data) {
    static int logged = 0;
    if (logged < 10) {
        logged++;
        char who[128], cb_who[128];
        diag_caller(__builtin_return_address(0), who, sizeof(who));
        diag_caller((void*)callback, cb_who, sizeof(cb_who));
        LOGI("DIAG dl_iterate_phdr called by %s (callback in %s)", who, cb_who);
    }
    if (real_dl_iterate_phdr) return real_dl_iterate_phdr(callback, data);
    return -1;
}
