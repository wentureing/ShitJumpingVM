// 模块 diag/：诊断子系统对外声明（T3 起）。
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2
#ifndef NEXTVM_DIAG_API_H
#define NEXTVM_DIAG_API_H

#include <cstddef>
#include <string>
#include <unordered_set>

// ---- diag/observe.cpp：开放诊断开关 / 白名单 / observe-only ----
bool ns_open_diag_enabled();
bool ns_lib_allow_hit(const char* lib_name);
bool ns_lib_allow_hit_locked(const char* lib_name);  // 调用方需持 g_allow_mutex
bool ns_lib_allow_configured();
bool ns_allow_symbol(const char* sym_name);
bool ns_observe_only(void* caller_ret);

// ---- diag/libc_trace.cpp：调用方归因 / libc 追踪 / 诊断行写入 ----
void diag_caller(void* ret_addr, char* buf, size_t len);
void wv_read_trace(const char* fn, const char* path, int fd, int err, void* caller_ret);
void ns_trace_libc_call(const char* fn, int dirfd, const char* path, int flags, int ret,
                        int err, void* caller_ret, const char* actual = nullptr);
void ns_write_diag_line(const char* file, const char* line);
void javacore_dump_io_syms(const char* lib_name);
std::unordered_set<std::string>& javacore_hooked_syms();
std::unordered_set<std::string>& javacore_unhooked_syms();

// ---- diag/prop_trace.cpp：PropTrace + __system_property_get hook 入口 ----
int hooked_system_property_get(const char* name, char* value);

// ---- diag/fs_stats.cpp：文件系统 hook 观测 ----
struct FsOpStats;
void fs_record(const char* op, const char* from, const char* to, int err);
void fs_note(FsOpStats* st, const char* op, const char* from, const char* to, int err);

// ---- diag/hook_stats.cpp：nativeGetHookStats 的输出组装 ----
void diag_format_hook_stats(char* buf, size_t cap);

#endif  // NEXTVM_DIAG_API_H
