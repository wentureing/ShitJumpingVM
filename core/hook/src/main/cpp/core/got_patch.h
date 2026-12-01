// GOT patch 的纯计算部分：ELF 动态段解析、指针归一化/窗口校验、重定位条目筛选。
// 不写内存、不 mprotect、不依赖 Android；执行层（写入/屏障/日志）留在 native-hook.cpp。
// 说明见 docs/代码镜像/core/hook/cpp/core/got_patch.md
#ifndef NEXTVM_CORE_GOT_PATCH_H
#define NEXTVM_CORE_GOT_PATCH_H

#include <cstddef>
#include <cstdint>

#include <link.h>  // ElfW(Sym) / ElfW(Rela) / ElfW(Dyn) / DT_*

namespace nextvm {
namespace gotpatch {

// A（exp/patchA）定义的合法窗口：库起始地址之上 256MB
constexpr std::size_t kMaxRelocWindowBytes = 256ull << 20;

// 未重定位的 d_ptr 是"文件内偏移"，落在 base 之下；已重定位的是绝对地址。
std::uintptr_t fix_dyn_ptr(std::uintptr_t base, std::uintptr_t p);

// 合法：非 0、>= base、且落在 base 之上 window 内。
bool ptr_in_window(std::uintptr_t base, std::uintptr_t p,
                   std::size_t window = kMaxRelocWindowBytes);

// PT_DYNAMIC 的解析结果（指针均已归一化且通过窗口校验；不合法者为 nullptr）。
struct DynLayout {
    const ElfW(Sym)* symtab;
    const char* strtab;
    const ElfW(Rela)* rela_plt;
    std::size_t rela_plt_size;
    const ElfW(Rela)* rela_dyn;
    std::size_t rela_dyn_size;
    bool use_rela;   // DT_PLTREL == DT_RELA
    int unrelocated; // 被窗口校验丢弃的项数（A 的观测值，写进 hook-syms.log）

    DynLayout()
        : symtab(nullptr),
          strtab(nullptr),
          rela_plt(nullptr),
          rela_plt_size(0),
          rela_dyn(nullptr),
          rela_dyn_size(0),
          use_rela(false),
          unrelocated(0) {}
};

DynLayout parse_dynamic(std::uintptr_t base, const ElfW(Dyn)* dynamic);

}  // namespace gotpatch
}  // namespace nextvm

#endif  // NEXTVM_CORE_GOT_PATCH_H
