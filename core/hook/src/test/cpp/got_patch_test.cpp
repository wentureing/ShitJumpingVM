// 固定 core/got_patch 的纯计算语义：指针归一化、256MB 窗口、动态段解析。
// 行为对照 native-hook.cpp 的 patch_library_got（A 的 d_ptr 归一化，崩溃区）。
#include "lib/got_patch.h"

#include <cstdio>
#include <cstring>

namespace {

int g_fail = 0;
int g_pass = 0;

void expect(bool cond, const char* what) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("FAIL: %s\n", what);
    }
}

constexpr std::uintptr_t kBase = 0x100000;  // 1 MiB
constexpr std::size_t kWin = nextvm::gotpatch::kMaxRelocWindowBytes;

// G1: 未重定位（p < base）→ 加 base；已重定位/0 → 原样
// 注意：base 必须**远大于** p 才能构造"未重定位"（真实库 base 是 0x7xxx_xxxxxx，文件偏移是几十 KB）。
void g1_fix_dyn_ptr() {
    using nextvm::gotpatch::fix_dyn_ptr;
    expect(fix_dyn_ptr(0x7000000000ull, 0) == 0, "G1 p=0 -> 0");
    // 真机崩溃现场：base 很大、d_ptr=0x9d98 是文件内偏移
    expect(fix_dyn_ptr(0x7000000000ull, 0x9d98) == 0x7000009d98ull,
           "G1 p<base -> p+base (real crash scene)");
    expect(fix_dyn_ptr(0x1000, 0x2000) == 0x2000, "G1 p>base -> unchanged");
    expect(fix_dyn_ptr(0x1000, 0x1000) == 0x1000, "G1 p==base -> unchanged");
    expect(fix_dyn_ptr(0, 0x9d98) == 0x9d98, "G1 base=0 -> unchanged");
}

// G2: 窗口校验边界（含 256MB 整点）
void g2_ptr_in_window() {
    using nextvm::gotpatch::ptr_in_window;
    expect(ptr_in_window(kBase, kBase), "G2 p==base -> in window");
    expect(ptr_in_window(kBase, kBase + kWin - 1), "G2 p==base+256MB-1 -> in window");
    expect(!ptr_in_window(kBase, kBase + kWin), "G2 p==base+256MB -> out");
    expect(!ptr_in_window(kBase, kBase - 1), "G2 p<base -> out");
    expect(!ptr_in_window(kBase, 0), "G2 p=0 -> out");
    expect(!ptr_in_window(0, kBase), "G2 base=0 -> out");
}

// 构造一个 PT_DYNAMIC：relocated=false 时所有 d_ptr 都是文件内偏移
struct Fixture {
    char blob[512];
    ElfW(Dyn) dyn[10];
    std::uintptr_t symtab_off;
    std::uintptr_t strtab_off;
    std::uintptr_t rel_off;

    void build(std::uintptr_t base, bool relocated) {
        std::memset(blob, 0, sizeof(blob));
        std::memset(dyn, 0, sizeof(dyn));
        symtab_off = 0x100;
        strtab_off = 0x200;
        rel_off = 0x300;

        auto p = [&](std::uintptr_t off) -> ElfW(Addr) {
            return static_cast<ElfW(Addr)>(relocated ? base + off : off);
        };

        dyn[0].d_tag = DT_SYMTAB;
        dyn[0].d_un.d_ptr = p(symtab_off);
        dyn[1].d_tag = DT_STRTAB;
        dyn[1].d_un.d_ptr = p(strtab_off);
        dyn[2].d_tag = DT_JMPREL;
        dyn[2].d_un.d_ptr = p(rel_off);
        dyn[3].d_tag = DT_PLTRELSZ;
        dyn[3].d_un.d_val = 24;
        dyn[4].d_tag = DT_PLTREL;
        dyn[4].d_un.d_val = DT_RELA;
        dyn[5].d_tag = DT_RELA;
        dyn[5].d_un.d_ptr = p(rel_off + 0x100);
        dyn[6].d_tag = DT_RELASZ;
        dyn[6].d_un.d_val = 48;
        dyn[7].d_tag = DT_NULL;
    }
};

// G3: 未重定位库 —— d_ptr 为偏移，解析后应等于 base+偏移
void g3_parse_unrelocated() {
    Fixture f;
    f.build(kBase, /*relocated=*/false);
    const auto L = nextvm::gotpatch::parse_dynamic(kBase, f.dyn);
    expect(L.symtab == reinterpret_cast<const ElfW(Sym)*>(kBase + f.symtab_off),
           "G3 symtab rebased");
    expect(L.strtab == reinterpret_cast<const char*>(kBase + f.strtab_off),
           "G3 strtab rebased");
    expect(L.rela_plt == reinterpret_cast<const ElfW(Rela)*>(kBase + f.rel_off),
           "G3 rela_plt rebased");
    expect(L.rela_dyn == reinterpret_cast<const ElfW(Rela)*>(kBase + f.rel_off + 0x100),
           "G3 rela_dyn rebased");
    expect(L.rela_plt_size == 24, "G3 plt size");
    expect(L.rela_dyn_size == 48, "G3 dyn size");
    expect(L.use_rela, "G3 use_rela from DT_PLTREL");
    expect(L.unrelocated == 0, "G3 no pointer dropped");
}

// G4: 已重定位库 —— 指针原样保留
void g4_parse_relocated() {
    Fixture f;
    f.build(kBase, /*relocated=*/true);
    const auto L = nextvm::gotpatch::parse_dynamic(kBase, f.dyn);
    expect(L.symtab == reinterpret_cast<const ElfW(Sym)*>(kBase + f.symtab_off),
           "G4 symtab kept");
    expect(L.strtab == reinterpret_cast<const char*>(kBase + f.strtab_off),
           "G4 strtab kept");
    expect(L.unrelocated == 0, "G4 no pointer dropped");
}

// G5: 窗口外指针（>= base+256MB）→ 置空并计入 unrelocated
void g5_parse_out_of_window() {
    Fixture f;
    f.build(kBase, /*relocated=*/false);
    f.dyn[0].d_un.d_ptr = static_cast<ElfW(Addr)>(kBase + kWin + 0x1000);
    const auto L = nextvm::gotpatch::parse_dynamic(kBase, f.dyn);
    expect(L.symtab == nullptr, "G5 out-of-window symtab dropped");
    expect(L.unrelocated == 1, "G5 unrelocated counted");
}

// G6: base=0 —— 不崩、指针全部被窗口校验丢弃（native 侧在 base==0 时直接返回，这里固定安全行为）
void g6_base_zero() {
    Fixture f;
    f.build(kBase, /*relocated=*/true);
    const auto L = nextvm::gotpatch::parse_dynamic(0, f.dyn);
    expect(L.symtab == nullptr && L.strtab == nullptr && L.rela_plt == nullptr &&
               L.rela_dyn == nullptr,
           "G6 base=0 drops all pointers");
    expect(L.unrelocated == 4, "G6 counts all four drops");
}

// G7: dynamic==nullptr —— 全空、不崩
void g7_null_dynamic() {
    const auto L = nextvm::gotpatch::parse_dynamic(kBase, nullptr);
    expect(L.symtab == nullptr && L.strtab == nullptr && L.rela_plt == nullptr &&
               L.rela_dyn == nullptr && L.unrelocated == 0,
           "G7 null dynamic -> empty layout");
}

// ---- 遍历段（R2-6b）：直接构造 DynLayout，绕过窗口校验 ----
struct RelocFixture {
    ElfW(Sym) syms[4];
    char strtab[16];
    ElfW(Rela) plt[3];
    ElfW(Rela) dyn[3];

    void build() {
        std::memset(syms, 0, sizeof(syms));
        std::memset(strtab, 0, sizeof(strtab));
        std::memcpy(strtab, "\0foo\0bar\0", 9);
        syms[1].st_name = 1;  // "foo"
        syms[2].st_name = 5;  // "bar"

        std::memset(plt, 0, sizeof(plt));
        plt[0].r_offset = 0x100;
        plt[0].r_info = (1ull << 32) | 1026u;  // JUMP_SLOT foo
        plt[1].r_offset = 0x108;
        plt[1].r_info = (2ull << 32) | 1026u;  // JUMP_SLOT bar
        plt[2].r_offset = 0x110;
        plt[2].r_info = (0ull << 32) | 1026u;  // sym_idx=0 → 跳过

        std::memset(dyn, 0, sizeof(dyn));
        dyn[0].r_offset = 0x200;
        dyn[0].r_info = (1ull << 32) | 1025u;  // GLOB_DAT foo → 命中
        dyn[1].r_offset = 0x208;
        dyn[1].r_info = (2ull << 32) | 1027u;  // RELATIVE bar → 跳过
        dyn[2].r_offset = 0x210;
        dyn[2].r_info = (1ull << 32) | 1025u;  // GLOB_DAT foo → 命中
    }

    nextvm::gotpatch::DynLayout layout() const {
        nextvm::gotpatch::DynLayout L;
        L.symtab = syms;
        L.strtab = strtab;
        L.rela_plt = plt;
        L.rela_plt_size = sizeof(plt);
        L.rela_dyn = dyn;
        L.rela_dyn_size = sizeof(dyn);
        L.use_rela = true;
        L.unrelocated = 0;
        return L;
    }
};

struct Counter {
    int hits = 0;
    int plt = 0;
    int dyn = 0;
    std::uintptr_t first_got = 0;
    int foo = 0;
    int bar = 0;
};

bool want_all(const char* name, std::size_t, void* ctx) {
    Counter* c = static_cast<Counter*>(ctx);
    if (std::strcmp(name, "foo") == 0) ++c->foo;
    if (std::strcmp(name, "bar") == 0) ++c->bar;
    return true;
}

void on_hit(const nextvm::gotpatch::RelocHit& h, void* ctx) {
    Counter* c = static_cast<Counter*>(ctx);
    if (c->hits == 0) c->first_got = h.got_addr;
    ++c->hits;
    if (h.table == 0) ++c->plt;
    if (h.table == 1) ++c->dyn;
}

bool want_foo_only(const char* name, std::size_t, void*) {
    return std::strcmp(name, "foo") == 0;
}

// G8: 只挑 GLOB_DAT（.rela.dyn）+ 跳过 RELATIVE / sym_idx=0
void g8_reloc_type_filter() {
    RelocFixture f;
    f.build();
    const auto L = f.layout();
    Counter c;
    nextvm::gotpatch::for_each_reloc(L, kBase, /*is_aarch64=*/true, nullptr, want_all,
                                     on_hit, &c);
    expect(c.plt == 2, "G8 plt hits == 2 (sym_idx=0 skipped)");
    expect(c.dyn == 2, "G8 dyn hits == 2 (RELATIVE skipped)");
    expect(c.hits == 4, "G8 total hits == 4");
}

// G9: GOT 槽地址 = base + r_offset
void g9_got_addr() {
    RelocFixture f;
    f.build();
    const auto L = f.layout();
    Counter c;
    nextvm::gotpatch::for_each_reloc(L, kBase, true, nullptr, want_all, on_hit, &c);
    expect(c.first_got == kBase + 0x100, "G9 got_addr == base + r_offset");
}

// G10: want 过滤生效（只认 foo）
void g10_want_filter() {
    RelocFixture f;
    f.build();
    const auto L = f.layout();
    Counter c;
    nextvm::gotpatch::for_each_reloc(L, kBase, true, nullptr, want_foo_only, on_hit, &c);
    // .rela.plt: foo = 1；.rela.dyn: foo ×2 = 2 → 3
    expect(c.hits == 3, "G10 want filter -> 3 hits");
    expect(c.bar == 0, "G10 bar filtered out");
}

// G11: use_rela=false → 不遍历（arm32 走 REL 分支，本函数不处理）
void g11_no_rela() {
    RelocFixture f;
    f.build();
    auto L = f.layout();
    L.use_rela = false;
    Counter c;
    nextvm::gotpatch::for_each_reloc(L, kBase, true, nullptr, want_all, on_hit, &c);
    expect(c.hits == 0, "G11 no traversal when REL");
}

}  // namespace

int main() {
    g1_fix_dyn_ptr();
    g2_ptr_in_window();
    g3_parse_unrelocated();
    g4_parse_relocated();
    g5_parse_out_of_window();
    g6_base_zero();
    g7_null_dynamic();
    g8_reloc_type_filter();
    g9_got_addr();
    g10_want_filter();
    g11_no_rela();

    std::printf("got_patch: pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
