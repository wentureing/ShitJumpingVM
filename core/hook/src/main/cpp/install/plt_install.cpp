// 模块 install/plt_install（T4 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "install_api.h"
#include "../state/native_state.h"
#include "../hooks/hooks_api.h"
#include "../core/lib/got_patch.h"
#include "../core/lib/lib_filter.h"
#include "../diag/diag_api.h"
#include "../log.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_set>
#include <sys/mman.h>
#include <unistd.h>
#include <dlfcn.h>
#include <link.h>
#include <errno.h>

#ifndef ELF_R_SYM
#ifdef __LP64__
#define ELF_R_SYM(info) ELF64_R_SYM(info)
#else
#define ELF_R_SYM(info) ELF32_R_SYM(info)
#endif
#endif

struct HookEntry {
    const char* symbol;
    void* hook_func;
    void** original_func;
};

static HookEntry g_hook_entries[] = {
    {"open",                    (void*)hooked_open,                 (void**)&real_open},
    {"openat",                  (void*)hooked_openat,               (void**)&real_openat},
    {"access",                  (void*)hooked_access,               (void**)&real_access},
    {"stat",                    (void*)hooked_stat,                 (void**)&real_stat},
    {"lstat",                   (void*)hooked_lstat,                (void**)&real_lstat},
    {"readlink",                (void*)hooked_readlink,             (void**)&real_readlink},
    {"fopen",                   (void*)hooked_fopen,                (void**)&real_fopen},
    {"__system_property_get",   (void*)hooked_system_property_get,  (void**)&real_system_property_get},
    {"open64",                  (void*)hooked_open,                 (void**)&real_open},
    {"openat64",                (void*)hooked_openat,               (void**)&real_openat},
    {"fopen64",                 (void*)hooked_fopen,                (void**)&real_fopen},
    {"dlopen",                  (void*)hooked_dlopen,               (void**)&real_dlopen},
    {"android_dlopen_ext",      (void*)hooked_android_dlopen_ext,   (void**)&real_android_dlopen_ext},
    {"__loader_android_dlopen_ext", (void*)hooked_loader_android_dlopen_ext,
                                    (void**)&real_loader_android_dlopen_ext},
    {"dl_iterate_phdr",         (void*)hooked_dl_iterate_phdr,      (void**)&real_dl_iterate_phdr},
    {"ptrace",                  (void*)hooked_ptrace,               (void**)&real_ptrace},
    {"syscall",                 (void*)hooked_syscall,              (void**)&real_syscall},
    {"fork",                    (void*)hooked_fork,                 (void**)&real_fork},
    {"opendir",                 (void*)hooked_opendir,              (void**)&real_opendir},
    {"mkdir",                   (void*)hooked_mkdir,                (void**)&real_mkdir},
    {"mkdirat",                 (void*)hooked_mkdirat,              (void**)&real_mkdirat},
    {"unlink",                  (void*)hooked_unlink,               (void**)&real_unlink},
    {"unlinkat",                (void*)hooked_unlinkat,             (void**)&real_unlinkat},
    {"rename",                  (void*)hooked_rename,               (void**)&real_rename},
    {"mmap",                    (void*)hooked_mmap,                 (void**)&real_mmap},
    {"mprotect",                (void*)hooked_mprotect,             (void**)&real_mprotect},
    {"connect",                 (void*)hooked_connect,              (void**)&real_connect},
    {"getaddrinfo",             (void*)hooked_getaddrinfo,          (void**)&real_getaddrinfo},
};
constexpr int g_hook_count = sizeof(g_hook_entries) / sizeof(g_hook_entries[0]);

constexpr int kAppliedSymsCap = 192;

struct GotPatchCtx {
    const char* lib_name = nullptr;
    const char* only_symbol = nullptr;
    int applied_here = 0;
    int applied_jmprel = 0;
    int applied_rela_dyn = 0;
    char* applied_syms = nullptr;
    int applied_syms_n = 0;
    int matched_hook = -1;
};



bool is_address_readable(const void* addr, size_t len) {
    if (addr == nullptr) return false;
    uintptr_t uaddr = reinterpret_cast<uintptr_t>(addr);
    // Reject addresses in the first 64KB (likely relative offsets, not real pointers)
    if (uaddr < 0x10000) return false;

    // Try writing to /proc/self/mem trick — but simplest: use msync as a probe
    size_t page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    uintptr_t page_start = uaddr & ~(page_size - 1);
    // msync on a non-mapped page returns -1 with ENOMEM
    if (msync(reinterpret_cast<void*>(page_start), page_size, MS_ASYNC) != 0) {
        return false;
    }
    // Also check the end of the range
    uintptr_t end_page = (uaddr + len - 1) & ~(page_size - 1);
    if (end_page != page_start) {
        if (msync(reinterpret_cast<void*>(end_page), page_size, MS_ASYNC) != 0) {
            return false;
        }
    }
    return true;
}

bool patch_got_entry(void** got_addr, void* new_func, void** old_func) {
    if (got_addr == nullptr) return false;
    // Validate the GOT address is in readable memory before dereferencing
    if (!is_address_readable(got_addr, sizeof(void*))) {
        LOGW("GOT addr %p not readable, skipping", got_addr);
        return false;
    }
    if (*got_addr == nullptr) return false;

    // Don't patch if already pointing to our hook
    if (*got_addr == new_func) return true;

    // Save the original
    if (old_func && *old_func == nullptr) {
        *old_func = *got_addr;
    }

    // Calculate page-aligned address
    size_t page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    uintptr_t page_start = reinterpret_cast<uintptr_t>(got_addr) & ~(page_size - 1);

    // Make page writable
    if (mprotect(reinterpret_cast<void*>(page_start), page_size,
                 PROT_READ | PROT_WRITE) != 0) {
        LOGE("mprotect RW failed for GOT entry at %p: %s",
             got_addr, strerror(errno));
        return false;
    }

    // Patch the GOT entry
    *got_addr = new_func;
    // ARM 弱内存模型：写完 GOT 后必须让其它核可见（否则可能长时间读到旧函数指针）。
    __sync_synchronize();
    g_native_stats.slots_patched.fetch_add(1, std::memory_order_relaxed);

    // Restore page permissions (read-only)
    mprotect(reinterpret_cast<void*>(page_start), page_size, PROT_READ);

    return true;
}

bool got_readable(const void* addr, std::size_t len, void* /*ctx*/) {
    return is_address_readable(addr, len);
}

bool got_want_sym(const char* sym_name, std::size_t /*sym_index*/, void* vctx) {
    GotPatchCtx* c = static_cast<GotPatchCtx*>(vctx);
    // v87: single-symbol pass (CM libDexHelper.so mmap-only)
    if (c->only_symbol != nullptr && strcmp(sym_name, c->only_symbol) != 0) return false;
    // 加载监视：libart/libdl 的"加载入口"这 1 个符号始终放行，
    // 否则 hooked_android_dlopen_ext 永远接不到 System.loadLibrary 的加载完成事件。
    const bool load_monitor =
        g_load_monitor.load(std::memory_order_relaxed) &&
        nextvm::libfilter::classify_load_monitor(c->lib_name, sym_name).allowed;
    if (load_monitor) {
        char mline[320];
        snprintf(mline, sizeof(mline), "load monitor allow lib=%s sym=%s\n",
                 c->lib_name != nullptr ? c->lib_name : "(null)", sym_name);
        ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", mline);
    }
    // 受限模式（诊断全量 / G3 白名单）：只 patch 允许的符号
    if (!load_monitor && (ns_open_diag_enabled() || ns_lib_allow_hit(c->lib_name)) &&
        !ns_allow_symbol(sym_name)) {
        return false;
    }
    // 深挖：libjavacore 的 PLT 里到底有哪些 I/O 符号，哪些没被我们 hook
    if (c->lib_name != nullptr && strstr(c->lib_name, "libjavacore") != nullptr) {
        static const char* const kIoSyms[] = {
            "open", "openat", "open64", "openat64", "__open_2", "__openat_2",
            "fopen", "fopen64", "stat", "stat64", "lstat", "statx",
            "access", "faccessat", "readlink", "readlinkat",
            "mkdir", "unlink", "rename", "opendir"};
        for (const char* io : kIoSyms) {
            if (strcmp(sym_name, io) != 0) continue;
            bool hookHas = false;
            for (int h = 0; h < g_hook_count; h++) {
                if (strcmp(sym_name, g_hook_entries[h].symbol) == 0) {
                    hookHas = true;
                    break;
                }
            }
            if (hookHas) {
                javacore_hooked_syms().insert(sym_name);
            } else {
                javacore_unhooked_syms().insert(sym_name);
            }
            break;
        }
    }
    for (int h = 0; h < g_hook_count; h++) {
        if (strcmp(sym_name, g_hook_entries[h].symbol) == 0) {
            c->matched_hook = h;
            return true;
        }
    }
    return false;
}

void got_on_hit(const nextvm::gotpatch::RelocHit& hit, void* vctx) {
    GotPatchCtx* c = static_cast<GotPatchCtx*>(vctx);
    if (c->matched_hook < 0 || c->matched_hook >= g_hook_count) return;
    const HookEntry& e = g_hook_entries[c->matched_hook];
    void** got_addr = reinterpret_cast<void**>(hit.got_addr);
    if (!patch_got_entry(got_addr, e.hook_func, e.original_func)) return;
    ++c->applied_here;
    if (hit.table == 0) {
        ++c->applied_jmprel;
    } else {
        ++c->applied_rela_dyn;
    }
    if (c->applied_syms_n < 12) {
        const std::size_t used = strlen(c->applied_syms);
        if (c->applied_syms_n > 0 && used + 1 < (std::size_t)kAppliedSymsCap) {
            strncat(c->applied_syms, ",", (std::size_t)kAppliedSymsCap - used - 1);
        }
        const std::size_t used2 = strlen(c->applied_syms);
        strncat(c->applied_syms, e.symbol, (std::size_t)kAppliedSymsCap - used2 - 1);
        ++c->applied_syms_n;
    }
    LOGD("Hooked %s in %s (%s)", e.symbol, c->lib_name,
         hit.table == 0 ? "RELA" : "RELA.DYN");
}

bool patch_library_got(uintptr_t base_addr, const char* lib_name,
                                const ElfW(Dyn)* dynamic,
                                const char* only_symbol) {
    if (dynamic == nullptr) return false;
    int applied_here = 0;  // 本库成功替换的 GOT 槽数（N2-C 观测用）
    // 诊断：本库实际打上的符号名（最多 12 个，超出截断）。用于回答
    // "trace 里看不到某次 open，是 hook 没打上还是被过滤掉了"。
    char applied_syms[kAppliedSymsCap] = {0};
    int applied_syms_n = 0;
    // 诊断分项：.rela.plt 与 .rela.dyn 各打了多少槽
    int applied_jmprel = 0;
    int applied_rela_dyn = 0;

    // 解析 PT_DYNAMIC + 指针归一化/窗口校验：纯逻辑在 core/got_patch（R2-6 搬出）。
    // 原来这里有两份等价实现（ns_fix_dyn_ptr 与 rebase_ptr lambda），已合并为一份。
    if (base_addr == 0) {
        LOGW("Skipping %s: base_addr=0, cannot rebase dynamic pointers", lib_name);
        return false;
    }
    const nextvm::gotpatch::DynLayout layout =
        nextvm::gotpatch::parse_dynamic(base_addr, dynamic);
    const ElfW(Sym)* symtab = layout.symtab;
    const char* strtab = layout.strtab;
    const ElfW(Rel)* rel_plt =
        reinterpret_cast<const ElfW(Rel)*>(const_cast<ElfW(Rela)*>(layout.rela_plt));
    const ElfW(Rela)* rela_plt = layout.rela_plt;
    const size_t rel_plt_size = layout.rela_plt_size;
    const size_t rela_plt_size = layout.rela_plt_size;
    const bool use_rela = layout.use_rela;
    // .rela.dyn：全局函数指针形式的外部调用（R_AARCH64_GLOB_DAT）落在这里，
    // 不在 .rela.plt。只遍历 JMPREL 会漏掉这类调用。
    const ElfW(Rela)* rela_dyn = layout.rela_dyn;
    const size_t rela_dyn_size = layout.rela_dyn_size;

    if (layout.unrelocated > 0) {
        char uline[288];
        snprintf(uline, sizeof(uline),
                 "patch skip: unrelocated lib=%s base=%p n=%d\n",
                 lib_name != nullptr ? lib_name : "(null)",
                 reinterpret_cast<void*>(base_addr), layout.unrelocated);
        ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", uline);
    }

    // ============ Hook 作用域过滤（sandboxsensor）============
    // 判据已抽到 core/lib_filter.cpp（N2-A）：四级优先级与关键词逐字照搬，
    // 本处只负责**日志文本**与早退；计数与 patch 动作不变。
    //   1) 容器自身（宿主 APK 的 lib 目录、libnextvm-native.so）  -> 永不 patch
    //   2) 图形栈（Adreno EGL/GLES/Vulkan 驱动、libllvm-glnext）  -> 永不 patch
    //   3) 应用/沙箱库（/data/app、/data/user、/virtual）          -> patch
    //   4) 其他系统库（/system、/apex、/vendor 的非图形库）        -> 由宏控制
#ifndef NS_HOOK_SYSTEM_LIBS
#define NS_HOOK_SYSTEM_LIBS 0
#endif

    if (lib_name != nullptr) {
        const nextvm::libfilter::Verdict verdict =
            nextvm::libfilter::classify_lib(lib_name, NS_HOOK_SYSTEM_LIBS != 0);
        switch (verdict.reason) {
            case nextvm::libfilter::Reason::kContainerSelf:
                g_native_stats.libs_skipped_self_host.fetch_add(
                    1, std::memory_order_relaxed);
                LOGI("GOT patch skipped (container self): %s", lib_name);
                break;
            case nextvm::libfilter::Reason::kGraphicsStack:
                g_native_stats.libs_skipped_graphics.fetch_add(
                    1, std::memory_order_relaxed);
                LOGI("GOT patch skipped (graphics stack): %s", lib_name);
                break;
            case nextvm::libfilter::Reason::kSystemLib:
                if (verdict.decision == nextvm::libfilter::Decision::kSkip) {
                    g_native_stats.libs_skipped_syslib.fetch_add(
                        1, std::memory_order_relaxed);
                    LOGI("GOT patch skipped (system lib, NS_HOOK_SYSTEM_LIBS=0): %s",
                         lib_name);
                }
                break;
            default:
                break;
        }
        if (verdict.decision == nextvm::libfilter::Decision::kSkip) {
            // 加载监视的库必须继续走到符号循环（否则监视永远不生效）：
            // 图形栈/容器自身仍一律跳过（历史事故：patch 图形栈导致 SIGABRT）。
            if (!nextvm::libfilter::should_process_lib(
                    lib_name, verdict.decision, verdict.reason,
                    g_load_monitor.load(std::memory_order_relaxed),
                    ns_open_diag_enabled(), ns_lib_allow_hit(lib_name))) {
                return false;
            }
        }
    }

    if (symtab == nullptr || strtab == nullptr) return false;
    // 只有 .rela.dyn 的库（无 PLT 表）也必须处理。
    if (rel_plt == nullptr && rela_plt == nullptr && rela_dyn == nullptr) return false;

    // Verify symtab and strtab are actually readable memory
    if (!is_address_readable(symtab, sizeof(ElfW(Sym))) ||
        !is_address_readable(strtab, 1)) {
        LOGW("Skipping %s: symtab(%p) or strtab(%p) not in readable memory",
             lib_name, symtab, strtab);
        return false;
    }

    // Also validate relocation table pointer
    if (use_rela && rela_plt) {
        if (!is_address_readable(rela_plt, sizeof(ElfW(Rela)))) {
            LOGW("Skipping %s: rela_plt(%p) not readable", lib_name, rela_plt);
            return false;
        }
    } else if (rel_plt) {
        if (!is_address_readable(rel_plt, sizeof(ElfW(Rel)))) {
            LOGW("Skipping %s: rel_plt(%p) not readable", lib_name, rel_plt);
            return false;
        }
    }

    // 两张重定位表共用同一套打槽逻辑（R2-6b：遍历已下沉到 core/got_patch）：
    //   .rela.plt（DT_JMPREL，JUMP_SLOT）—— PLT 跳转
    //   .rela.dyn（DT_RELA，GLOB_DAT）  —— 全局函数指针形式的外部调用
#if defined(__aarch64__)
    const bool is_aarch64 = true;
#else
    const bool is_aarch64 = false;
#endif
    if (use_rela) {
        GotPatchCtx gctx;
        gctx.lib_name = lib_name;
        gctx.only_symbol = only_symbol;
        gctx.applied_syms = applied_syms;
        nextvm::gotpatch::for_each_reloc(layout, base_addr, is_aarch64, got_readable,
                                         got_want_sym, got_on_hit, &gctx);
        applied_here = gctx.applied_here;
        applied_jmprel = gctx.applied_jmprel;
        applied_rela_dyn = gctx.applied_rela_dyn;
        applied_syms_n = gctx.applied_syms_n;
    }

    if (!use_rela && rel_plt != nullptr && rel_plt_size > 0) {
        // Process REL entries (arm32, x86)
        size_t count = rel_plt_size / sizeof(ElfW(Rel));
        for (size_t i = 0; i < count; i++) {
            const ElfW(Rel)& entry = rel_plt[i];
            size_t sym_idx = ELF_R_SYM(entry.r_info);
            if (sym_idx == 0) continue;

            // Validate sym_idx access is safe
            const ElfW(Sym)* sym_entry_ptr = &symtab[sym_idx];
            if (!is_address_readable(sym_entry_ptr, sizeof(ElfW(Sym)))) continue;

            uint32_t st_name = symtab[sym_idx].st_name;
            const char* sym_name = strtab + st_name;
            if (!is_address_readable(sym_name, 1)) continue;
            if (sym_name[0] == '\0') continue;
            // v87: single-symbol pass (CM libDexHelper.so mmap-only)
            if (only_symbol != nullptr && strcmp(sym_name, only_symbol) != 0)
                continue;
            // 受限模式（诊断全量 / G3 白名单）：只 patch 允许的符号
            if ((ns_open_diag_enabled() || ns_lib_allow_hit(lib_name)) &&
                !ns_allow_symbol(sym_name))
                continue;

            for (int h = 0; h < g_hook_count; h++) {
                if (strcmp(sym_name, g_hook_entries[h].symbol) == 0) {
                    void** got_addr = reinterpret_cast<void**>(
                        base_addr + entry.r_offset);
                    if (patch_got_entry(got_addr, g_hook_entries[h].hook_func,
                                       g_hook_entries[h].original_func)) {
                        ++applied_here;
                        if (applied_syms_n < 12) {
                            if (applied_syms_n > 0) {
                                strncat(applied_syms, ",",
                                        sizeof(applied_syms) - strlen(applied_syms) - 1);
                            }
                            strncat(applied_syms, sym_name,
                                    sizeof(applied_syms) - strlen(applied_syms) - 1);
                            ++applied_syms_n;
                        }
                        LOGD("Hooked %s in %s (REL)", sym_name, lib_name);
                    }
                    break;
                }
            }
        }
    }

    if (applied_here > 0) {
        g_native_stats.libs_applied.fetch_add(1, std::memory_order_relaxed);
        // 诊断：把"这个库实际打上了哪些符号"落盘。
        // 只对 app/沙箱库写（量小），避免 1000+ 系统库把文件刷爆。
        if (lib_name != nullptr && (std::strstr(lib_name, "/data/") != nullptr ||
                                    std::strstr(lib_name, "virtual") != nullptr)) {
            char line[384];
            snprintf(line, sizeof(line),
                     "patch syms: applied=%d jmprel=%d rela_dyn=%d lib=%s syms=[%s]\n",
                     applied_here, applied_jmprel, applied_rela_dyn, lib_name, applied_syms);
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        }
    }
    javacore_dump_io_syms(lib_name);
    return applied_here > 0;
}

unsigned long long v90b_fnv1a64(const unsigned char* data,
                                        size_t len) {
    unsigned long long h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

void v90b_read_bss(const char* name, uintptr_t base) {
    if (base == 0) return;
    const bool is_helper = strstr(name, "libDexHelper.so") != nullptr;
    const uintptr_t bss = base + (is_helper ? 0x15000 : 0x13000);
    const char* lib = is_helper ? "DexHelper" : "dexjni";
    static std::atomic<int> s_helper_count{0};
    static std::atomic<int> s_dexjni_count{0};
    static std::atomic<bool> s_helper_capped{false};
    static std::atomic<bool> s_dexjni_capped{false};
    std::atomic<int>& count = is_helper ? s_helper_count : s_dexjni_count;
    std::atomic<bool>& capped = is_helper ? s_helper_capped : s_dexjni_capped;
    const int seq = count.fetch_add(1, std::memory_order_relaxed);
    if (seq >= 8) {
        if (!capped.exchange(true, std::memory_order_relaxed)) {
            LOGI("V90B BSS CAP lib=%s", lib);
        }
        return;
    }
    const uintptr_t keybuf = bss + 0x50;
    if (!is_address_readable(reinterpret_cast<const void*>(keybuf), 20)) {
        LOGI("V90B BSS SKIP lib=%s seq=%d base=%p unreadable", lib, seq,
             reinterpret_cast<void*>(base));
        return;
    }
    unsigned int off40 = 0, off7c = 0, slot80 = 0;
    bool off_ok = true;
    if (is_address_readable(reinterpret_cast<const void*>(bss + 0x40), 4)) {
        off40 = *reinterpret_cast<const volatile unsigned int*>(bss + 0x40);
    } else {
        off_ok = false;
    }
    if (is_address_readable(reinterpret_cast<const void*>(bss + 0x7c), 4)) {
        off7c = *reinterpret_cast<const volatile unsigned int*>(bss + 0x7c);
    } else {
        off_ok = false;
    }
    if (is_address_readable(reinterpret_cast<const void*>(bss + 0x80), 4)) {
        slot80 = *reinterpret_cast<const volatile unsigned int*>(bss + 0x80);
    } else {
        off_ok = false;
    }
    const unsigned char* kb =
        reinterpret_cast<const unsigned char*>(keybuf);
    bool all_zero = true;
    for (int i = 0; i < 20; i++) {
        if (kb[i] != 0) {
            all_zero = false;
            break;
        }
    }
    const unsigned long long fp = v90b_fnv1a64(kb, 20);
    LOGI("V90B BSS lib=%s seq=%d base=%p keybuf_zero=%d keybuf_fp=%llx "
         "off40=%x off7c=%x slot80_zero=%d off_ok=%d",
         lib, seq, reinterpret_cast<void*>(base), all_zero ? 1 : 0, fp,
         off40, off7c, slot80 == 0 ? 1 : 0, off_ok ? 1 : 0);
}

int install_hooks_callback(struct dl_phdr_info* info, size_t /*size*/, void* /*data*/) {
    if (info->dlpi_name == nullptr) return 0;
    g_native_stats.libs_scanned.fetch_add(1, std::memory_order_relaxed);

    // v90: INIT 后 BSS 读取。位置注意：必须放在 g_patched_bases
    // early-return 之前——窗口块在 early-return 之后、只跑首见，
    // 而 BSS 读要每 pass 都跑（时间线），故放此处。CM 门控用
    // g_spoofed_package_name（回调里 v57 块的同款门控；第二匿名
    // 命名空间的 g_sc_guest_pkg 在此位置不可见）。
    if (g_v90_bss_probe &&
        g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity" &&
        (strstr(info->dlpi_name, "libDexHelper.so") != nullptr ||
         strstr(info->dlpi_name, "libdexjni.so") != nullptr)) {
        v90b_read_bss(info->dlpi_name, info->dlpi_addr);
    }

    // Already processed by an earlier pass — nothing to do.
    if (info->dlpi_addr != 0 && g_patched_bases.count(info->dlpi_addr)) return 0;

    const char* name = info->dlpi_name;

    // Skip empty names (main executable) and our own library
    if (name[0] == '\0') return 0;
    if (strstr(name, "libnextvm") != nullptr) {
        g_native_stats.libs_skipped_self.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    // v87: open the mmap-probe window when a shell loader lib first
    // appears in the link map. Set before every early return below so
    // even the v57-exempt CM libDexHelper.so opens the window.
    if (strstr(name, "libDexHelper.so") != nullptr ||
        strstr(name, "libdexjni.so") != nullptr) {
        g_v87_window_open.store(true, std::memory_order_relaxed);
    }

    // v89: own window flag, same position (before every early return).
    // CM path mirrors v87; probe-all (noise) path opens on the first
    // callback for any library, so a non-CM guest can prove liveness.
    // The flag gate (g_v89_syscall) is checked at use time, not here,
    // so opening the flag itself is harmless without the flag file.
    if (strstr(name, "libDexHelper.so") != nullptr ||
        strstr(name, "libdexjni.so") != nullptr) {
        if (!g_v89_window_open.exchange(true, std::memory_order_relaxed)) {
            LOGI("V89 WINDOW opened by=%s", name);
        }
    } else if (g_v87_probe_all) {
        if (!g_v89_window_open.exchange(true, std::memory_order_relaxed)) {
            LOGI("V89 WINDOW opened (probe-all) by=%s", name);
        }
    }

    // Skip the linker itself
    if (strstr(name, "linker") != nullptr) {
        g_native_stats.libs_skipped_system.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    // Skip vDSO and other kernel-mapped objects (no valid GOT to patch)
    if (strstr(name, "vdso") != nullptr) {
        g_native_stats.libs_skipped_system.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    if (strstr(name, "[vdso]") != nullptr) {
        g_native_stats.libs_skipped_system.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    // v57: never GOT-patch the CM guest's SecNeo mini-linker stub for
    // file I/O — its post-load file/JNI plumbing must stay pristine
    // (see the g_proc_spoof_suspended note above). Keyed to the armed
    // guest so other guests' libDexHelper.so (e.g. Unicom's) is
    // unaffected. v87 exception: patch ONLY the mmap entry, so the
    // Tier 1 probe can see the loader's own mappings; every other
    // symbol stays exempt. v89 extends the exception to mprotect so
    // the GOT control witness can see the stub's PLT mprotect calls;
    // raw-svc calls from the stub stay invisible to GOT hooks by nature.
    if (strstr(name, "libDexHelper.so") != nullptr &&
        g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity") {
        LOGI("install_hooks: libDexHelper.so mmap+mprotect-only patch "
             "(SecNeo stub exempt from file-I/O hooks, pkg=%s)",
             g_spoofed_package_name.c_str());
        const ElfW(Dyn)* dynamic = nullptr;
        for (int i = 0; i < info->dlpi_phnum; i++) {
            if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
                dynamic = reinterpret_cast<const ElfW(Dyn)*>(
                    info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
                break;
            }
        }
        if (dynamic != nullptr) {
            patch_library_got(info->dlpi_addr, name, dynamic, "mmap");
            patch_library_got(info->dlpi_addr, name, dynamic, "mprotect");
        }
        g_native_stats.libs_patched.fetch_add(1, std::memory_order_relaxed);
        if (info->dlpi_addr != 0) g_patched_bases.insert(info->dlpi_addr);
        return 0;
    }

    // Skip libraries that commonly have RELRO-protected GOTs causing issues.
    // 例外：加载监视名单内的库必须继续（否则 M1 永远打不上 libart 的 android_dlopen_ext）。
    {
        if (nextvm::libfilter::is_hardcoded_skip_lib(
                name, g_load_monitor.load(std::memory_order_relaxed))) {
            g_native_stats.libs_skipped_system.fetch_add(1, std::memory_order_relaxed);
            return 0;
        }
    }
    if (strstr(name, "libhwbinder") != nullptr) {
        g_native_stats.libs_skipped_system.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    // Find PT_DYNAMIC segment
    const ElfW(Dyn)* dynamic = nullptr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dynamic = reinterpret_cast<const ElfW(Dyn)*>(
                info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }

    if (dynamic != nullptr) {
        // 白名单未下发时系统库先被跳过；记入 g_skipped_libs，等 nativeSetLibAllow
        // 下发后由 repatch_loaded_libs() 重评（配置晚于库加载，这是事实时序）。
        const bool applied = patch_library_got(info->dlpi_addr, name, dynamic);
        // libs_patched 维持旧语义：过回调即计数（不管是否真打上槽），基线判据依赖它
        g_native_stats.libs_patched.fetch_add(1, std::memory_order_relaxed);
        if (applied || ns_lib_allow_configured()) {
            if (info->dlpi_addr != 0) g_patched_bases.insert(info->dlpi_addr);
        } else if (info->dlpi_addr != 0) {
            g_skipped_libs.insert(info->dlpi_addr);
            g_skipped_names[info->dlpi_addr] = name;
        }
        return 0;
    }

    g_native_stats.libs_patched.fetch_add(1, std::memory_order_relaxed);
    if (info->dlpi_addr != 0) g_patched_bases.insert(info->dlpi_addr);

    return 0;
}

bool install_plt_hooks() {
    LOGI("Installing PLT hooks via GOT patching...");

    // Resolve original function pointers first (before hooking)
    if (!real_open)
        real_open = (orig_open_t)dlsym(RTLD_DEFAULT, "open");
    if (!real_openat)
        real_openat = (orig_openat_t)dlsym(RTLD_DEFAULT, "openat");
    if (!real_access)
        real_access = (orig_access_t)dlsym(RTLD_DEFAULT, "access");
    if (!real_stat)
        real_stat = (orig_stat_t)dlsym(RTLD_DEFAULT, "stat");
    if (!real_lstat)
        real_lstat = (orig_lstat_t)dlsym(RTLD_DEFAULT, "lstat");
    if (!real_readlink)
        real_readlink = (orig_readlink_t)dlsym(RTLD_DEFAULT, "readlink");
    if (!real_fopen)
        real_fopen = (orig_fopen_t)dlsym(RTLD_DEFAULT, "fopen");
    if (!real_system_property_get)
        real_system_property_get = (orig_system_property_get_t)dlsym(
            RTLD_DEFAULT, "__system_property_get");
    if (!real_dlopen)
        real_dlopen = (orig_dlopen_t)dlsym(RTLD_DEFAULT, "dlopen");
    if (!real_android_dlopen_ext)
        real_android_dlopen_ext = (orig_android_dlopen_ext_t)dlsym(
            RTLD_DEFAULT, "android_dlopen_ext");
    if (!real_dl_iterate_phdr)
        real_dl_iterate_phdr = (orig_dl_iterate_phdr_t)dlsym(
            RTLD_DEFAULT, "dl_iterate_phdr");
    if (!real_ptrace)
        real_ptrace = (orig_ptrace_t)dlsym(RTLD_DEFAULT, "ptrace");
    if (!real_syscall)
        real_syscall = (orig_syscall_t)dlsym(RTLD_DEFAULT, "syscall");
    if (!real_fork)
        real_fork = (orig_fork_t)dlsym(RTLD_DEFAULT, "fork");
    if (!real_opendir)
        real_opendir = (orig_opendir_t)dlsym(RTLD_DEFAULT, "opendir");
    real_mkdir = (orig_mkdir_t)dlsym(RTLD_DEFAULT, "mkdir");
    real_mkdirat = (orig_mkdirat_t)dlsym(RTLD_DEFAULT, "mkdirat");
    real_unlink = (orig_unlink_t)dlsym(RTLD_DEFAULT, "unlink");
    real_unlinkat = (orig_unlinkat_t)dlsym(RTLD_DEFAULT, "unlinkat");
    real_rename = (orig_rename_t)dlsym(RTLD_DEFAULT, "rename");
    if (!real_mmap)
        real_mmap = (orig_mmap_t)dlsym(RTLD_DEFAULT, "mmap");
    if (!real_mprotect)
        real_mprotect = (orig_mprotect_t)dlsym(RTLD_DEFAULT, "mprotect");
    if (!real_connect)
        real_connect = (orig_connect_t)dlsym(RTLD_DEFAULT, "connect");
    if (!real_getaddrinfo)
        real_getaddrinfo =
            (orig_getaddrinfo_t)dlsym(RTLD_DEFAULT, "getaddrinfo");

    if (!real_open || !real_openat || !real_access || !real_stat ||
        !real_connect || !real_getaddrinfo) {
        LOGE("Failed to resolve one or more libc functions via dlsym");
        return false;
    }

    // Iterate all loaded libraries and patch GOT entries
    {
        std::lock_guard<std::mutex> lock(g_patch_mutex);
        dl_iterate_phdr(install_hooks_callback, nullptr);
    }

    LOGI("PLT hooks installed successfully");
    return true;
}