// 模块 path/redirect：路径隐藏 / 重定向 / 诊断路径豁免（T6 从 native-hook.cpp 搬出，函数体逐字照搬）。
#include "path_api.h"
#include "../state/native_state.h"
#include "../core/path/diag_path.h"
#include "../core/path/path_spoof.h"
#include "../core/path/path_rules.h"
#include "../core/path/gateway.h"
#include <vector>
#include "../core/diag/diag_channels.inc"
#include "../log.h"

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>

constexpr int kDiagMarkerCapacity = 64;


// 诊断文件名 marker（复用 diag_channels.inc 的三张表，合并成一个指针数组）
const char* const* diag_markers(int* outCount) {
    static const char* merged[kDiagMarkerCapacity] = {};
    static int mergedCount = 0;
    static std::once_flag once;
    std::call_once(once, [] {
        int n = 0;
        auto push = [&](const char* const* arr, size_t cnt) {
            for (size_t i = 0; i < cnt && n < kDiagMarkerCapacity; ++i) merged[n++] = arr[i];
        };
        push(kDiagMarkersShared, sizeof(kDiagMarkersShared) / sizeof(kDiagMarkersShared[0]));
        push(kDiagMarkersKotlinOnly, sizeof(kDiagMarkersKotlinOnly) / sizeof(kDiagMarkersKotlinOnly[0]));
        push(kDiagMarkersCppOnly, sizeof(kDiagMarkersCppOnly) / sizeof(kDiagMarkersCppOnly[0]));
        mergedCount = n;
    });
    if (outCount != nullptr) *outCount = mergedCount;
    return merged;
}

nextvm::diag::DiagPathKind classify_diag_path(const char* path) {
    int n = 0;
    const char* const* markers = diag_markers(&n);
    return nextvm::diag::classify(path, g_diag_roots.load(std::memory_order_relaxed), markers, n);
}

bool is_path_hidden(const char* path) {
    if (path == nullptr || path[0] == '\0') return false;
    // 2026-12-15：改走 PathGateway（规范化 + hidden **子树**判定，取代旧 exact 集合）。
    static const nextvm::path::RuleTable kNoRules;
    static const std::vector<std::string> kNoTerminals;
    const nextvm::path::Decision d =
        nextvm::path::resolve(std::string(path), kNoRules, g_hidden_paths, kNoTerminals);
    return d.action == nextvm::path::Action::DENY && d.reason != nullptr &&
           std::string(d.reason) == "hidden";
}

std::string redirect_path(const char* path) {
    if (path == nullptr || path[0] == '\0') return "";
    // 诊断路径豁免：命中前缀 => 永不翻译（返回空即"不翻译"，所有调用方自动受益）。
    // 说明见 docs/输出/变更/20261128-分层开关与日志配置计划.md §4.1
    if (classify_diag_path(path) == nextvm::diag::DiagPathKind::kNoTranslate) {
        g_diag_no_xlat.fetch_add(1, std::memory_order_relaxed);
        return "";
    }
    // 2026-12-15：统一走 PathGateway（规范化 → hidden 子树 → 规则 MAP 含 alias 等价族 → 目标合法性）。
    // terminal 根 = 规则目标前缀（沙箱真实根） + B 态外置根 + 容器数据根：
    //   - 已经是 terminal 的路径直接 PASS（幂等，不再翻译）；
    //   - 规则映射结果必须落在 terminal 内（否则 DENY/escape）。
    std::vector<std::string> terminals;
    terminals.reserve(g_path_redirects.size() + 2);
    for (const auto& kv : g_path_redirects) terminals.push_back(kv.second);
    terminals.push_back("/storage/emulated/0/vsandbox/");
    terminals.push_back("/data/user/0/com.nextvm.app/");
    const nextvm::path::Decision d =
        nextvm::path::resolve(std::string(path), g_path_redirects, g_hidden_paths, terminals);
    if (d.action == nextvm::path::Action::MAP) return d.path;
    return "";
}

bool is_proc_self_path(const char* path) {
    if (path == nullptr) return false;
    return strncmp(path, "/proc/self/", 11) == 0;
}
