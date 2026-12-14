// 模块 install/late_patch（T4 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "install_api.h"
#include "../state/native_state.h"
#include "../hooks/hooks_api.h"
#include "../diag/diag_api.h"
#include "../core/lib/lib_filter.h"
#include "../core/lib/lib_name.h"
#include "../seccomp/seccomp_api.h"
#include "../log.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <dlfcn.h>
#include <link.h>

struct JustLoadedCtx {
    char base[256];
    bool patched;
};

constexpr int kPatchQuietMs = 50;

constexpr int kPatchMaxWaitMs = 300;



void request_patch_pass() {
    g_patch_requests.fetch_add(1, std::memory_order_relaxed);
    // 已有未处理的请求：本请求被合并进同一趟 pass，不必重复唤醒
    if (g_patch_dirty.exchange(true, std::memory_order_acq_rel)) {
        g_native_stats.patch_merged.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_patch_req_cv.notify_one();
}

bool is_graphics_load(const char* filename) {
    if (filename == nullptr) return false;
    return strstr(filename, "libEGL") != nullptr ||
           strstr(filename, "libGLES") != nullptr ||
           strstr(filename, "GLESv") != nullptr ||
           strstr(filename, "vulkan") != nullptr ||
           strstr(filename, "adreno") != nullptr ||
           strstr(filename, "llvm-glnext") != nullptr;
}

bool should_request_pass_for(const char* dlopen_name) {
    if (dlopen_name == nullptr || dlopen_name[0] == '\0') return false;  // dlopen(NULL)
#ifndef NS_HOOK_SYSTEM_LIBS
#define NS_HOOK_SYSTEM_LIBS 0
#endif
    const nextvm::libfilter::Verdict verdict =
        nextvm::libfilter::classify_lib(dlopen_name, NS_HOOK_SYSTEM_LIBS != 0);
    if (verdict.decision == nextvm::libfilter::Decision::kSkip) {
        // 例外：加载监视名单（libart/libdl 的加载入口）必须继续，否则 M1/M2 永远打不上
        return nextvm::libfilter::should_process_lib(
            dlopen_name, verdict.decision, verdict.reason,
            g_load_monitor.load(std::memory_order_relaxed), ns_open_diag_enabled(),
            ns_lib_allow_hit(dlopen_name));
    }
    return true;
}

void repatch_loaded_libs() {
    if (!g_initialized) return;
    std::vector<std::pair<uintptr_t, std::string>> todo;
    {
        std::lock_guard<std::mutex> lock(g_allow_mutex);
        if (g_lib_allow_libs.empty()) return;
        for (const auto& kv : g_skipped_names) {
            if (ns_lib_allow_hit_locked(kv.second.c_str())) todo.emplace_back(kv.first, kv.second);
        }
    }
    if (todo.empty()) return;

    size_t patched = 0;
    for (const auto& item : todo) {
        struct Ctx {
            uintptr_t base;
            bool applied;
        } ctx{item.first, false};
        dl_iterate_phdr(
            [](struct dl_phdr_info* info, size_t, void* data) -> int {
                Ctx* c = static_cast<Ctx*>(data);
                if (info->dlpi_addr != c->base) return 0;
                const ElfW(Dyn)* dyn = nullptr;
                for (int i = 0; i < info->dlpi_phnum; i++) {
                    if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
                        dyn = reinterpret_cast<const ElfW(Dyn)*>(
                            info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
                        break;
                    }
                }
                if (dyn != nullptr) {
                    c->applied = patch_library_got(info->dlpi_addr, info->dlpi_name, dyn);
                    if (c->applied) g_patched_bases.insert(info->dlpi_addr);
                }
                return 1;
            },
            &ctx);
        if (ctx.applied) ++patched;
    }
    {
        std::lock_guard<std::mutex> lock(g_allow_mutex);
        for (const auto& item : todo) {
            g_skipped_libs.erase(item.first);
            g_skipped_names.erase(item.first);
        }
    }
    LOGI("repatch_loaded_libs: candidates=%zu patched=%zu", todo.size(), patched);
}

int patch_just_loaded_cb(struct dl_phdr_info* info, size_t, void* data) {
    JustLoadedCtx* c = static_cast<JustLoadedCtx*>(data);
    if (info->dlpi_name == nullptr || info->dlpi_name[0] == '\0') return 0;
    if (!nextvm::libname::tail_match(info->dlpi_name, c->base)) return 0;
    const ElfW(Dyn)* dyn = nullptr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const ElfW(Dyn)*>(
                info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (dyn != nullptr) {
        c->patched = patch_library_got(info->dlpi_addr, info->dlpi_name, dyn);
        if (info->dlpi_addr != 0) g_patched_bases.insert(info->dlpi_addr);
    }
    return 1;  // 找到即停
}

bool looks_like_non_elf(const char* filename) {
    if (filename == nullptr) return false;
    return strstr(filename, ".dex") != nullptr || strstr(filename, ".oat") != nullptr ||
           strstr(filename, ".vdex") != nullptr || strstr(filename, ".apk") != nullptr ||
           strstr(filename, ".art") != nullptr;
}

JustLoadedResult patch_just_loaded(const char* filename) {
    if (filename == nullptr || filename[0] == '\0' || !g_initialized) {
        return JustLoadedResult::kNotFound;
    }
    std::unique_lock<std::mutex> lock(g_patch_mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        g_native_stats.sync_miss_locked.fetch_add(1, std::memory_order_relaxed);
        return JustLoadedResult::kLocked;   // 异步 pass 正在跑：交给它
    }

    JustLoadedCtx c{};
    nextvm::libname::basename_of(filename, c.base, sizeof(c.base));
    if (c.base[0] == '\0') return JustLoadedResult::kNotFound;

    const auto t0 = std::chrono::steady_clock::now();
    dl_iterate_phdr(patch_just_loaded_cb, &c);
    const auto us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0).count());

    g_native_stats.sync_patch_calls.fetch_add(1, std::memory_order_relaxed);
    if (us > 5000) g_native_stats.sync_patch_slow.fetch_add(1, std::memory_order_relaxed);
    if (c.patched) return JustLoadedResult::kPatched;

    g_native_stats.sync_miss_notfound.fetch_add(1, std::memory_order_relaxed);
    if (looks_like_non_elf(filename)) {
        g_native_stats.sync_miss_dex.fetch_add(1, std::memory_order_relaxed);
    }
    return JustLoadedResult::kNotFound;
}

void patch_newly_loaded_libraries() {
    static thread_local bool in_pass = false;
    if (in_pass || !g_initialized) return;
    in_pass = true;

    size_t added = 0;
    {
        std::lock_guard<std::mutex> lock(g_patch_mutex);
        size_t before = g_patched_bases.size();
        dl_iterate_phdr(install_hooks_callback, nullptr);
        added = g_patched_bases.size() - before;
    }
    if (added > 0) {
        LOGI("Late-patch: GOT hooks applied to %zu newly loaded librar%s",
             added, added == 1 ? "y" : "ies");
    }
    g_native_stats.late_passes.fetch_add(1, std::memory_order_relaxed);
    g_native_stats.late_libs_added.fetch_add(
        static_cast<int>(added), std::memory_order_relaxed);

    sc_refresh_modules();
    in_pass = false;
}

void patch_thread_main() {
    for (;;) {
        {
            std::unique_lock<std::mutex> lk(g_patch_req_mu);
            g_patch_req_cv.wait_for(lk, std::chrono::milliseconds(200), [] {
                return g_patch_dirty.load(std::memory_order_acquire);
            });
            if (!g_patch_dirty.exchange(false, std::memory_order_acq_rel)) continue;
        }
        // 去抖：等到"连续 kPatchQuietMs 无新请求"再开跑，总等待不超过 kPatchMaxWaitMs。
        // 这样 app 启动期间成百上千次 dlopen 会被合并成少数几趟 pass。
        {
            const auto start = std::chrono::steady_clock::now();
            int quiet_ms = 0;
            while (quiet_ms < kPatchQuietMs) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                if (g_patch_dirty.exchange(false, std::memory_order_acq_rel)) {
                    quiet_ms = 0;  // 又有新请求：重新计时
                } else {
                    quiet_ms += 10;
                }
                const auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - start)
                                        .count();
                if (waited >= kPatchMaxWaitMs) break;
            }
            g_patch_dirty.store(false, std::memory_order_release);
        }
        const uint64_t n = g_patch_passes.fetch_add(1, std::memory_order_relaxed) + 1;
        patch_newly_loaded_libraries();
        // 每 20 次打一行，避免刷爆 hook-syms.log
        if (n == 1 || n % 20 == 0) {
            char line[192];
            snprintf(line, sizeof(line),
                     "patch async pass #%llu req=%llu done\n",
                     static_cast<unsigned long long>(n),
                     static_cast<unsigned long long>(
                         g_patch_requests.load(std::memory_order_relaxed)));
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        }
    }
}

void start_patch_thread_once() {
    static std::atomic<bool> started{false};
    if (started.exchange(true)) return;
    std::thread(patch_thread_main).detach();
    ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log",
                       "patch async thread started\n");
}