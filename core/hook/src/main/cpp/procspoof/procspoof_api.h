// 模块 procspoof/：/proc/self 伪造对外声明（T5 声明化；T6 搬实现）。
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2
#ifndef NEXTVM_PROCSPOOF_API_H
#define NEXTVM_PROCSPOOF_API_H

#include "../core/proc/proc_spoof.h"

using ProcSpoofKind = nextvm::procspoof::Kind;
constexpr ProcSpoofKind PROC_SPOOF_NONE = ProcSpoofKind::kNone;
constexpr ProcSpoofKind PROC_SPOOF_CMDLINE = ProcSpoofKind::kCmdline;
constexpr ProcSpoofKind PROC_SPOOF_MAPS = ProcSpoofKind::kMaps;
constexpr ProcSpoofKind PROC_SPOOF_COMM = ProcSpoofKind::kComm;
constexpr ProcSpoofKind PROC_SPOOF_STATUS = ProcSpoofKind::kStatus;
constexpr ProcSpoofKind PROC_SPOOF_STAT = ProcSpoofKind::kStat;

ProcSpoofKind match_proc_spoof(const char* path);
int make_proc_spoof_fd(ProcSpoofKind kind, const char* src_path = nullptr);

#endif  // NEXTVM_PROCSPOOF_API_H
