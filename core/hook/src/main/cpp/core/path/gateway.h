// 路径网关（PathGateway）骨架 —— 2026-12-15；纯逻辑，无 Android/JNI 依赖。
// 设计与迁移步骤：docs/设计/设计-多级路径翻译无冲突-20261215.md §六。
// 红线：本目录不得 include <jni.h>/<android/*>/<link.h>/<sys/*>（host 可测）。
#pragma once

#include <string>
#include <vector>

#include "path_rules.h"

namespace nextvm {
namespace path {

/** 统一决策结果（PASS/MAP/DENY/EMULATE），对应设计文档 §6.1。 */
enum class Action { PASS, MAP, DENY, EMULATE };

struct Decision {
    Action action = Action::PASS;
    std::string path;     // MAP = 翻译后的路径；其它 = 原路径
    int err = 0;          // DENY 时的 errno（约定 2=ENOENT）
    const char* reason = "";
};

/** 词法规范化：折叠 '.'/'..'、合并多余 '/'、去尾斜杠（保持绝对/相对性）。 */
std::string normalize_lexical(const std::string& path);

/**
 * 统一解析入口（骨架）：规范化 → terminal → hidden → 规则最长前缀 → 目标合法检查。
 *
 * TODO(2026-12-15)：当前为**骨架**（只做 normalize + PASS，未接入任何 hook，行为零变化）。
 * 后续按设计文档 §六 6.3 顺序填：1) 规范化 2) terminals PASS 3) hidden 子树 DENY(ENOENT)
 * 4) 规则 MAP 5) 目标越界 DENY(ENOENT)。
 */
Decision resolve(const std::string& path,
                 const RuleTable& rules,
                 const HiddenSet& hidden,
                 const std::vector<std::string>& terminal_roots);

}  // namespace path
}  // namespace nextvm
