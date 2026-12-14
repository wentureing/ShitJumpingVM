// 模块 seccomp/ 内部声明：seccomp 各文件之间互相调用的符号（T8b/T8c 拆出后补）。
// 外部只经 seccomp_api.h（sc_arm / sc_refresh_modules）。
#ifndef NEXTVM_SECCOMP_INTERNAL_H
#define NEXTVM_SECCOMP_INTERNAL_H

#include <cstddef>
#include <cstdint>
#include <signal.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <sys/types.h>
#include <sys/ioctl.h>

// seccomp 通知 ioctl 号（原 native-hook.cpp 在 #if __aarch64__ 内定义）
#define SC_NOTIF_RECV _IOWR('!', 0, struct seccomp_notif)
#define SC_NOTIF_SEND _IOWR('!', 1, struct seccomp_notif_resp)
#define SC_NOTIF_ID_VALID _IOW('!', 2, uint64_t)
#define SC_NOTIF_ADDFD _IOW('!', 3, struct seccomp_notif_addfd)

#include <sys/socket.h>
#include <link.h>
#include "../state/native_state.h"
#include "../core/proc/maps_line.h"

namespace mapsline = nextvm::mapsline;

struct SegvwKAct;  // 定义在 segvw/segvw.cpp（签名只用指针）

int sc_phdr_cb(struct dl_phdr_info* info, size_t, void*);
const ScModule* sc_find(uintptr_t pc);
const char* sc_strstr(const char* hay, const char* needle);
bool sc_streq(const char* a, const char* b);
void sc_app(char* buf, int& len, int cap, const char* s);
void sc_app_dec(char* buf, int& len, int cap, long v);
void sc_app_hex(char* buf, int& len, int cap, unsigned long long v);
void sc_write_diag(long nr, const ScModule* mod, uintptr_t pc, const char* path, long dirfd);
bool sc_is_trapped_nr(long nr);
bool sc_is_own_apk_path(const char* p);
bool sc_is_v83_open_path(const char* p);
bool sc_is_v84_lib_path(const char* p);
long sc_install_prog(const struct sock_filter* f, size_t n, bool notif, bool tsync, const char* ver);
long sc_install_filter_ex(bool notif, bool with_signals = true, bool tsync = true);
long sc_install_filter_ex_v89(bool notif, bool with_signals = true, bool tsync = true);
long sc_install_filter_ex_v91(bool notif, bool with_signals = true, bool tsync = true);
long sc_install_filter_ex_v92(bool notif, bool with_signals = true, bool tsync = true);
bool sc_path_is_maps(const char* p);
long sc_serve_maps(long oflags);
bool sc_redirect_shell_lib(const char* path, char* out, int cap);
int sc_rewrite_fd_target(const char* in, char* out, int cap);
void sc_handle(int sig, siginfo_t* info, void* uctx);
void sc_v91_record_fd(long fd, int lib);
int sc_v91_lookup_fd(long fd);
bool sc_v91_contains(const char* p, const char* needle);
int sc_v91_lib_tag(const char* p);
void sc_v91_snapshot(const char* lib);
bool sc_serve_notif(struct seccomp_notif* req, struct seccomp_notif_resp* resp);
void sc_watchdog_threads();
void* sc_watchdog_main(void*);
void sc_slogf(const char* fmt, ...);
bool sc_tid_is_own_thread(long tid);
void* sc_supervisor_thread(void*);
int sc_copy_remote_str(long tid, unsigned long addr, char* out, int cap);
unsigned long sc_task_syscall_sp(unsigned tid);
void sc_sigreturn_guard(unsigned tid);
long segvw_raw_sigaction(int sig, const SegvwKAct* act, SegvwKAct* old);
void segvw_raw_query(int sig, SegvwKAct* old);
void segvw_record_saved(int idx, const struct sigaction& sa);
int segvw_index(int sig);
long segvw_read_maps();
bool segvw_resolve(const char* buf, long n, unsigned long long addr, unsigned long long* base_out, char* path_out, int pcap);
void segvw_append_resolved(char* line, int& len, int cap, const char* tag, const char* maps, long total, unsigned long long addr);
bool segvw_line_at(const char* buf, long n, unsigned long long addr, int which, char* out, int ocap);
void segvw_read_comm(char* out, int ocap);
void segvw_handler(int sig, siginfo_t* si, void* uct);
void segvw_install_one(int idx, bool log_it);
void segvw_install();
void segvw_reassert();

#endif  // NEXTVM_SECCOMP_INTERNAL_H
