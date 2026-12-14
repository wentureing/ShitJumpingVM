// GOT patch 纯计算实现（从 native-hook.cpp 的 patch_library_got 逐段搬出，包名/句柄参数化）。
// 说明见 docs/代码镜像/core/hook/cpp/core/lib/got_patch.md
#include "got_patch.h"

#include "lib_filter.h"  // should_patch_reloc：重定位类型筛选的唯一实现


namespace nextvm {
namespace gotpatch {

std::uintptr_t fix_dyn_ptr(std::uintptr_t base, std::uintptr_t p) {
    if (p == 0) return 0;
    return (base != 0 && p < base) ? p + base : p;
}

bool ptr_in_window(std::uintptr_t base, std::uintptr_t p, std::size_t window) {
    if (p == 0 || base == 0) return false;
    if (p < base) return false;
    const std::uintptr_t delta = p - base;
    // 用 64 位比较，避免 32 位 size_t 溢出
    return static_cast<unsigned long long>(delta) <
           static_cast<unsigned long long>(window);
}

DynLayout parse_dynamic(std::uintptr_t base, const ElfW(Dyn)* dynamic) {
    DynLayout out;
    if (dynamic == nullptr) return out;

    for (const ElfW(Dyn)* dyn = dynamic; dyn->d_tag != DT_NULL; dyn++) {
        switch (dyn->d_tag) {
            case DT_SYMTAB:
                out.symtab = reinterpret_cast<const ElfW(Sym)*>(
                    fix_dyn_ptr(base, dyn->d_un.d_ptr));
                break;
            case DT_STRTAB:
                out.strtab = reinterpret_cast<const char*>(
                    fix_dyn_ptr(base, dyn->d_un.d_ptr));
                break;
            case DT_JMPREL:
                out.rela_plt = reinterpret_cast<const ElfW(Rela)*>(
                    fix_dyn_ptr(base, dyn->d_un.d_ptr));
                break;
            case DT_PLTRELSZ:
                out.rela_plt_size = dyn->d_un.d_val;
                break;
            case DT_PLTREL:
                out.use_rela = (dyn->d_un.d_val == DT_RELA);
                break;
            case DT_RELA:
                out.rela_dyn = reinterpret_cast<const ElfW(Rela)*>(
                    fix_dyn_ptr(base, dyn->d_un.d_ptr));
                break;
            case DT_RELASZ:
                out.rela_dyn_size = dyn->d_un.d_val;
                break;
            default:
                break;
        }
    }

    // 归一化后仍不合理的指针一律丢弃（宁可不 patch，也不能解引用野指针）
    if (out.symtab != nullptr && !ptr_in_window(base, (std::uintptr_t)out.symtab)) {
        out.symtab = nullptr;
        ++out.unrelocated;
    }
    if (out.strtab != nullptr && !ptr_in_window(base, (std::uintptr_t)out.strtab)) {
        out.strtab = nullptr;
        ++out.unrelocated;
    }
    if (out.rela_plt != nullptr && !ptr_in_window(base, (std::uintptr_t)out.rela_plt)) {
        out.rela_plt = nullptr;
        ++out.unrelocated;
    }
    if (out.rela_dyn != nullptr && !ptr_in_window(base, (std::uintptr_t)out.rela_dyn)) {
        out.rela_dyn = nullptr;
        ++out.unrelocated;
    }
    return out;
}

void for_each_reloc(const DynLayout& layout, std::uintptr_t base, bool is_aarch64,
                    ReadableFn readable, WantSymFn want, OnHitFn on_hit, void* ctx) {
    if (!layout.use_rela || want == nullptr || on_hit == nullptr) return;
    if (layout.symtab == nullptr || layout.strtab == nullptr) return;

    const ElfW(Rela)* tables[2] = {layout.rela_plt, layout.rela_dyn};
    const std::size_t sizes[2] = {layout.rela_plt_size, layout.rela_dyn_size};

    for (int tbl = 0; tbl < 2; ++tbl) {
        const ElfW(Rela)* table = tables[tbl];
        const std::size_t size = sizes[tbl];
        if (table == nullptr || size == 0) continue;

        const std::size_t count = size / sizeof(ElfW(Rela));
        for (std::size_t i = 0; i < count; ++i) {
            const ElfW(Rela)& entry = table[i];
            const unsigned type = static_cast<unsigned>(entry.r_info & 0xffffffffULL);
            // .rela.dyn 只处理 GLOB_DAT：RELATIVE/ABS64/COPY 的 r_offset 未必是函数指针，
            // 误 patch 会让后续调用跳到错误地址（实测 SIGSEGV，崩在 probe-runner 线程）。
            if (!nextvm::libfilter::should_patch_reloc(tbl, type, is_aarch64)) continue;

            const std::size_t sym_idx = static_cast<std::size_t>(entry.r_info >> 32);
            if (sym_idx == 0) continue;

            const ElfW(Sym)* sym = &layout.symtab[sym_idx];
            if (readable != nullptr && !readable(sym, sizeof(ElfW(Sym)), ctx)) continue;

            const char* name = layout.strtab + sym->st_name;
            if (readable != nullptr && !readable(name, 1, ctx)) continue;
            if (name[0] == '\0') continue;

            if (!want(name, sym_idx, ctx)) continue;

            RelocHit hit;
            hit.got_addr = base + static_cast<std::uintptr_t>(entry.r_offset);
            hit.sym_index = sym_idx;
            hit.table = tbl;
            on_hit(hit, ctx);
        }
    }
}

}  // namespace gotpatch
}  // namespace nextvm
