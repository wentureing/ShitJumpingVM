// host 侧向量测试：直接编译 core/lib_filter.cpp（不需要 Android SDK/NDK）。
//
// 固定的是"哪些库会被 GOT patch、因为哪一条判据"—— 这块历史上是渲染崩溃 /
// popup 闪退的来源（图形栈被误 patch、系统库范围放大），此前零测试。
//
// 用法：lib_filter_test <lib_filter_vectors.tsv>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "lib/lib_filter.h"

namespace {

std::vector<std::string> splitTabs(const std::string& line) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : line) {
        if (c == '\t') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

const char* decision_name(nextvm::libfilter::Decision d) {
    return d == nextvm::libfilter::Decision::kPatch ? "patch" : "skip";
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: lib_filter_test <lib_filter_vectors.tsv>\n";
        return 2;
    }
    std::ifstream in(argv[1]);
    if (!in) {
        std::cerr << "cannot open " << argv[1] << "\n";
        return 2;
    }

    int total = 0;
    int failed = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        const std::vector<std::string> cols = splitTabs(line);
        if (cols.size() < 4) continue;

        const std::string& libCol = cols[0];
        const bool systemLibs = cols[1] == "1";
        const std::string& wantDecision = cols[2];
        const std::string& wantReason = cols[3];

        const char* lib = (libCol == "<null>") ? nullptr : libCol.c_str();
        const nextvm::libfilter::Verdict v =
            nextvm::libfilter::classify_lib(lib, systemLibs);
        const std::string gotDecision = decision_name(v.decision);
        const std::string gotReason = nextvm::libfilter::reason_name(v.reason);

        ++total;
        if (gotDecision == wantDecision && gotReason == wantReason) {
            std::cout << "[ok] lib=" << (lib == nullptr ? "<null>" : libCol)
                      << " system_libs=" << (systemLibs ? 1 : 0) << " -> "
                      << gotDecision << "/" << gotReason << "\n";
        } else {
            ++failed;
            std::cerr << "[FAIL] lib=" << (lib == nullptr ? "<null>" : libCol)
                      << " system_libs=" << (systemLibs ? 1 : 0) << "\n"
                      << "     expected=" << wantDecision << "/" << wantReason << "\n"
                      << "       actual=" << gotDecision << "/" << gotReason << "\n";
        }
    }

    // 不变量：判据优先级不依赖向量文件
    struct Inv { const char* name; bool ok; };
    const std::vector<Inv> invariants = {
        // 无名字：原逻辑不过滤（照常 patch）
        {"nullptr_patches", nextvm::libfilter::classify_lib(nullptr, false).decision ==
                                nextvm::libfilter::Decision::kPatch},
        // 自身优先于 app_lib：宿主库在 /data/app/ 下，仍必须 skip
        {"self_beats_app_lib",
         nextvm::libfilter::classify_lib(
             "/data/app/~~q==/com.nextvm.app-q==/lib/arm64/libx.so", false).reason ==
             nextvm::libfilter::Reason::kContainerSelf},
        // 图形栈优先于"系统库开关"：打开 NS_HOOK_SYSTEM_LIBS 也不能 patch 图形栈
        {"graphics_beats_system_toggle",
         nextvm::libfilter::classify_lib("/system/lib64/libEGL_x.so", true).decision ==
             nextvm::libfilter::Decision::kSkip},
        // 空串（非 nullptr）走完整判据 → 落到系统库
        {"empty_string_is_system_lib",
         nextvm::libfilter::classify_lib("", false).reason ==
             nextvm::libfilter::Reason::kSystemLib},
    };
    for (const auto& inv : invariants) {
        ++total;
        if (inv.ok) {
            std::cout << "[ok] invariant " << inv.name << "\n";
        } else {
            ++failed;
            std::cerr << "[FAIL] invariant " << inv.name << "\n";
        }
    }

    // list_matches / list_exact：G3 白名单的匹配语义（2026-11-28）
    // 关键回归：属性/配置里是**短库名**，实际传入的是**长路径** —— 方向不能反。
    struct MatchCase {
        const char* name;
        const char* csv;
        const char* subject;
        bool expect;
    };
    const std::vector<MatchCase> matchCases = {
        {"V1_path_contains_item", "libjavacore",
         "/apex/com.android.art/lib64/libjavacore.so", true},
        {"V2_multi_item", "libmonochrome_64,libjavacore",
         "/apex/com.android.art/lib64/libjavacore.so", true},
        {"V3_no_false_hit", "libmonochrome_64",
         "/apex/com.android.art/lib64/libjavacore.so", false},
        {"V4_pkg_hit", "mark.via,com.sandbox.probe", "com.sandbox.probe", true},
        {"V5_pkg_no_false_hit", "mark.via", "com.sandbox.probe", false},
        {"V6_missing", "", "/apex/libjavacore.so", false},
    };
    for (const auto& c : matchCases) {
        ++total;
        const bool got = nextvm::libfilter::list_matches(c.csv, c.subject);
        if (got == c.expect) {
            std::cout << "[ok] list_matches " << c.name << "\n";
        } else {
            ++failed;
            std::cerr << "[FAIL] list_matches " << c.name << " expected=" << c.expect
                      << " actual=" << got << "\n";
        }
    }

    // list_exact：符号名有前缀包含（open ⊂ openat），必须精确
    struct ExactCase {
        const char* name;
        const char* csv;
        const char* needle;
        bool expect;
    };
    const std::vector<ExactCase> exactCases = {
        {"E1_exact_hit", "open,openat,stat", "openat", true},
        {"E2_no_prefix_hit", "open,stat", "openat", false},
        {"E3_no_substring_hit", "openat", "open", false},
        {"E4_empty_list", "", "open", false},
    };
    for (const auto& c : exactCases) {
        ++total;
        const bool got = nextvm::libfilter::list_exact(c.csv, c.needle);
        if (got == c.expect) {
            std::cout << "[ok] list_exact " << c.name << "\n";
        } else {
            ++failed;
            std::cerr << "[FAIL] list_exact " << c.name << " expected=" << c.expect
                      << " actual=" << got << "\n";
        }
    }

    // ---- 加载监视（LOAD_MONITOR）：只对两个系统库各放行 1 个符号 ----
    // 规则是"库名子串 + 符号名精确"双约束：因此不会误命中其它库。
    // M3/M4/M5/M6 固定"同库其它符号必须仍被拒绝"——防止规则被放宽成"整库放行"；
    // M7 固定"其它库即便符号名相同也不放行"。实测 libhwui.so（图形栈）的 PLT 里有 dlopen，
    // 若只按符号名放行就会把图形栈拉进来（历史事故：RenderThread SIGABRT）。
    struct MonitorCase {
        const char* name;
        const char* lib;   // nullptr 表示 <null>
        const char* sym;
        bool expect;
    };
    const std::vector<MonitorCase> monitorCases = {
        // 命中
        {"M1_libart_android_dlopen_ext",
         "/apex/com.android.art/lib64/libart.so", "android_dlopen_ext", true},
        {"M2_libdl_loader_android_dlopen_ext",
         "/apex/com.android.runtime/lib64/bionic/libdl.so",
         "__loader_android_dlopen_ext", true},
        // 同库的其它符号必须仍被拒绝（安全边界：不能顺手放开 open/stat）
        {"M3_libart_open_rejected",
         "/apex/com.android.art/lib64/libart.so", "open", false},
        {"M4_libart_stat_rejected",
         "/apex/com.android.art/lib64/libart.so", "stat", false},
        {"M5_libdl_dlopen_rejected",
         "/apex/com.android.runtime/lib64/bionic/libdl.so", "dlopen", false},
        {"M6_libdl_loader_dlopen_rejected",
         "/apex/com.android.runtime/lib64/bionic/libdl.so", "__loader_dlopen", false},
        // 其它库即便符号名相同也不放行
        {"M7_other_lib_same_sym_rejected",
         "/system/lib64/libutils.so", "android_dlopen_ext", false},
        {"M8_app_lib_rejected",
         "/data/app/~~x==/a-1/lib/arm64/libfoo.so", "android_dlopen_ext", false},
        // 空指针
        {"M9_null_lib", nullptr, "android_dlopen_ext", false},
        {"M10_null_sym", "/apex/com.android.art/lib64/libart.so", nullptr, false},
    };
    for (const auto& c : monitorCases) {
        ++total;
        const auto v = nextvm::libfilter::classify_load_monitor(c.lib, c.sym);
        if (v.allowed == c.expect) {
            std::cout << "[ok] load_monitor " << c.name << "\n";
        } else {
            ++failed;
            std::cerr << "[FAIL] load_monitor " << c.name << " expected=" << c.expect
                      << " actual=" << v.allowed << "\n";
        }
    }

    // ---- is_load_monitor_lib：库级"必须继续处理"的判定（只匹配库名）----
    struct MonitorLibCase {
        const char* name;
        const char* lib;
        bool expect;
    };
    const std::vector<MonitorLibCase> monitorLibCases = {
        {"L1_libart", "/apex/com.android.art/lib64/libart.so", true},
        {"L2_libdl", "/apex/com.android.runtime/lib64/bionic/libdl.so", true},
        {"L3_libhwui_graphics_rejected", "/system/lib64/libhwui.so", false},
        {"L4_libutils", "/system/lib64/libutils.so", false},
        {"L5_null", nullptr, false},
    };
    for (const auto& c : monitorLibCases) {
        ++total;
        const bool got = nextvm::libfilter::is_load_monitor_lib(c.lib);
        if (got == c.expect) {
            std::cout << "[ok] is_load_monitor_lib " << c.name << "\n";
        } else {
            ++failed;
            std::cerr << "[FAIL] is_load_monitor_lib " << c.name << " expected=" << c.expect
                      << " actual=" << got << "\n";
        }
    }
    // ---- should_process_lib：修的是"库级 skip 短路使加载监视永不生效"（本轮 4 个 bug 之一）----
    namespace LF = nextvm::libfilter;
    struct ProcessCase {
        const char* name;
        const char* lib;
        LF::Decision decision;
        LF::Reason reason;
        bool monitorEnabled;
        bool diagEnabled;
        bool libAllowHit;
        bool expect;
    };
    const std::vector<ProcessCase> processCases = {
        // 本来就该 patch 的库：一律继续
        {"P1_app_lib", "/data/app/x/libfoo.so", LF::Decision::kPatch, LF::Reason::kAppLib,
         false, false, false, true},
        // 系统库 + 无任何例外：跳过（历史行为）
        {"P2_syslib_plain", "/system/lib64/libutils.so", LF::Decision::kSkip,
         LF::Reason::kSystemLib, false, false, false, false},
        // ★监视库命中：必须继续（否则 M1/M2 永远打不上）
        {"P3_monitor_libart", "/apex/com.android.art/lib64/libart.so", LF::Decision::kSkip,
         LF::Reason::kSystemLib, true, false, false, true},
        {"P4_monitor_libdl", "/apex/com.android.runtime/lib64/bionic/libdl.so",
         LF::Decision::kSkip, LF::Reason::kSystemLib, true, false, false, true},
        // 监视开关关掉：回到历史行为
        {"P5_monitor_disabled", "/apex/com.android.art/lib64/libart.so",
         LF::Decision::kSkip, LF::Reason::kSystemLib, false, false, false, false},
        // ★图形栈即使命中监视也必须跳过（历史事故：patch 图形栈 SIGABRT）
        {"P6_graphics_never", "/system/lib64/libhwui.so", LF::Decision::kSkip,
         LF::Reason::kGraphicsStack, true, true, true, false},
        // 容器自身同理
        {"P7_self_never", "/data/app/~~x==/com.nextvm.app-1/lib/arm64/libnextvm-native.so",
         LF::Decision::kSkip, LF::Reason::kContainerSelf, true, true, true, false},
        // 诊断全量 / G3 白名单：系统库也 patch
        {"P8_diag_syslib", "/system/lib64/libfoo.so", LF::Decision::kSkip,
         LF::Reason::kSystemLib, false, true, false, true},
        {"P9_liballow_syslib", "/system/lib64/libfoo.so", LF::Decision::kSkip,
         LF::Reason::kSystemLib, false, false, true, true},
    };
    for (const auto& c : processCases) {
        ++total;
        const bool got = LF::should_process_lib(c.lib, c.decision, c.reason,
                                                c.monitorEnabled, c.diagEnabled,
                                                c.libAllowHit);
        if (got == c.expect) {
            std::cout << "[ok] should_process_lib " << c.name << "\n";
        } else {
            ++failed;
            std::cerr << "[FAIL] should_process_lib " << c.name
                      << " expected=" << c.expect << " actual=" << got << "\n";
        }
    }

    // ---- is_hardcoded_skip_lib：修的是"install_hooks_callback 硬编码跳过 libart"----
    struct HardSkipCase {
        const char* name;
        const char* lib;
        bool monitorEnabled;
        bool expect;   // true = 应跳过
    };
    const std::vector<HardSkipCase> hardSkipCases = {
        {"H1_libart_plain", "/apex/com.android.art/lib64/libart.so", false, true},
        {"H2_libart_monitor_on", "/apex/com.android.art/lib64/libart.so", true, false},
        {"H3_libdl_not_hardcoded", "/apex/com.android.runtime/lib64/bionic/libdl.so", false,
         false},
        {"H4_other_syslib", "/system/lib64/libutils.so", false, false},
        {"H5_null", nullptr, true, false},
    };
    for (const auto& c : hardSkipCases) {
        ++total;
        const bool got = LF::is_hardcoded_skip_lib(c.lib, c.monitorEnabled);
        if (got == c.expect) {
            std::cout << "[ok] is_hardcoded_skip_lib " << c.name << "\n";
        } else {
            ++failed;
            std::cerr << "[FAIL] is_hardcoded_skip_lib " << c.name
                      << " expected=" << c.expect << " actual=" << got << "\n";
        }
    }

    // ---- should_patch_reloc：修的是".rela.dyn 未过滤重定位类型导致 SIGSEGV"----
    struct RelocCase {
        const char* name;
        int table;       // 0 = .rela.plt, 1 = .rela.dyn
        unsigned type;
        bool aarch64;
        bool expect;     // true = 应处理
    };
    const std::vector<RelocCase> relocCases = {
        // .rela.plt：保持历史行为（全是 JUMP_SLOT），不按类型筛
        {"R1_plt_any_type", 0, 1026u, true, true},
        {"R2_plt_zero_type", 0, 0u, true, true},
        // .rela.dyn on arm64：只有 GLOB_DAT(1025) 处理
        {"R3_dyn_glob_dat", 1, 1025u, true, true},
        {"R4_dyn_jump_slot", 1, 1026u, true, false},
        {"R5_dyn_relative", 1, 1027u, true, false},
        {"R6_dyn_abs64", 1, 257u, true, false},
        {"R7_dyn_copy", 1, 1024u, true, false},
        {"R8_dyn_zero", 1, 0u, true, false},
        // 非 arm64：不遍历 .rela.dyn
        {"R9_dyn_non_arm64", 1, 1025u, false, false},
    };
    for (const auto& c : relocCases) {
        ++total;
        const bool got = LF::should_patch_reloc(c.table, c.type, c.aarch64);
        if (got == c.expect) {
            std::cout << "[ok] should_patch_reloc " << c.name << "\n";
        } else {
            ++failed;
            std::cerr << "[FAIL] should_patch_reloc " << c.name
                      << " expected=" << c.expect << " actual=" << got << "\n";
        }
    }

    std::cout << "lib_filter_test: " << (total - failed) << "/" << total << " passed\n";
    return failed == 0 ? 0 : 1;
}
