// GOT patch 纯计算实现（从 native-hook.cpp 的 patch_library_got 逐段搬出，包名/句柄参数化）。
// 说明见 docs/代码镜像/core/hook/cpp/core/got_patch.md
#include "got_patch.h"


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

}  // namespace gotpatch
}  // namespace nextvm
