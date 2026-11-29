// 诊断路径三态分类（纯逻辑，host g++ 可测）。
//
// 为什么单独成 TU：这段逻辑决定"哪条路径永不翻译"，一旦误判会把 guest 数据也豁免掉
// （隔离直接失效），所以必须能用 golden 向量固定住。
//
// 说明见 docs/输出/变更/20261128-分层开关与日志配置计划.md §4.1
#pragma once

#include <cstddef>
#include <cstdint>

namespace nextvm {
namespace diag {

/** 前缀数量上限：每次 I/O 都要遍历，超过会拖慢热路径。 */
constexpr int kMaxRoots = 8;

/** 单个前缀的最大长度（含结尾 '\0'）。 */
constexpr size_t kMaxRootLen = 160;

/**
 * 三态分类结果。
 *
 * - kNone        普通路径：走完整翻译流程
 * - kCountOnly   诊断**文件**（文件名命中）：仍翻译，但计数隔离
 * - kNoTranslate 诊断**目录**（前缀命中）：完全不翻译、不计数
 */
enum class DiagPathKind : uint8_t {
    kNone = 0,
    kCountOnly = 1,
    kNoTranslate = 2,
};

/** 前缀快照：由 native 侧持有，读路径无锁（整体换指针）。 */
struct Roots {
    uint8_t count = 0;
    const char* roots[kMaxRoots] = {nullptr};
    size_t lens[kMaxRoots] = {0};

    bool empty() const { return count == 0; }
};

/**
 * 把逗号分隔的前缀串解析进 Roots（就地复制到 arena）。
 *
 * 规则（与 §4.1.4 的硬约束一致）：
 *  - 前缀必须以 '/' 结尾；
 *  - 必须含 "files" 或等于允许的诊断根模式（调用方另行校验 guest 数据形态）；
 *  - 最多 kMaxRoots 条，超出的丢弃并返回实际条数。
 *
 * @param csv        逗号分隔前缀；nullptr/空串 => count=0
 * @param arena      ≥ kMaxRoots*kMaxRootLen 字节的可写区（由调用方持有，生命周期 ≥ Roots）
 * @param arenaSize  arena 大小
 * @return 实际收录的前缀条数
 */
int parse_roots(const char* csv, char* arena, size_t arenaSize, Roots* out);

/**
 * 分类一条路径。
 *
 * 判定顺序（顺序即语义）：
 *   1) 空路径                    -> kNone
 *   2) 前缀命中 roots[i]         -> kNoTranslate     （最高优先）
 *   3) 文件名命中 markers[j]     -> kCountOnly
 *   4) 其它                      -> kNone
 *
 * @param path     原始路径（guest 看到的形态）
 * @param roots    诊断前缀快照（可为 nullptr/空）
 * @param markers  诊断文件名 marker 列表（现有 diag_channels.inc 的并集）
 * @param markerCount marker 个数
 */
DiagPathKind classify(const char* path, const Roots* roots, const char* const* markers, int markerCount);

/** 供测试/日志用：把枚举转成稳定字符串。 */
const char* kind_name(DiagPathKind k);

}  // namespace diag
}  // namespace nextvm
