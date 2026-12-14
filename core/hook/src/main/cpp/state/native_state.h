// 模块 state/：全部可变全局状态的声明（定义在 native_state.cpp）。
// 分区：core / real_ptrs / install / seccomp / segvw / prop_trace / fs_stats / java_io / diag
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2（T1 状态收口）
#ifndef NEXTVM_NATIVE_STATE_H
#define NEXTVM_NATIVE_STATE_H

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>

#include <android/dlext.h>
#include <dirent.h>
#include <dlfcn.h>
#include <jni.h>
#include <link.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "../core/path/diag_path.h"
#include "../core/diag/diag_ring.h"

// ---- 类型（T1 从 native-hook.cpp 移出，定义照搬）----

// 关键过程统计（插桩）
struct NativeHookStats {
    std::atomic<int> libs_scanned{0};
    std::atomic<int> libs_patched{0};
    std::atomic<int> libs_skipped_self{0};
    std::atomic<int> libs_skipped_system{0};
    std::atomic<int> libs_skipped_self_host{0};
    std::atomic<int> libs_skipped_graphics{0};
    std::atomic<int> libs_skipped_syslib{0};
    std::atomic<int> libs_applied{0};
    std::atomic<int> slots_patched{0};
    std::atomic<int> late_passes{0};
    std::atomic<int> late_libs_added{0};
    std::atomic<int> patch_merged{0};
    std::atomic<int> sync_patch_calls{0};
    std::atomic<int> sync_patch_slow{0};
    std::atomic<int> sync_miss_locked{0};
    std::atomic<int> sync_miss_notfound{0};
    std::atomic<int> sync_miss_dex{0};
    std::atomic<int> spoof_calls{0};
    std::atomic<int> maps_lines{0};
    std::atomic<int> maps_hidden{0};
};

// 文件系统 hook 观测设施
struct FsOpStats {
    std::atomic<int> total{0};
    std::atomic<int> translated{0};
    std::atomic<int> fail{0};
    FsOpStats() = default;
    FsOpStats(const FsOpStats&) = delete;
    FsOpStats& operator=(const FsOpStats&) = delete;
    void reset() {
        total.store(0);
        translated.store(0);
        fail.store(0);
    }
};

constexpr int FS_RECENT_CAP = 32;
struct FsRecord {
    char op[12];
    char from[192];
    char to[192];
    int err;
};

struct V148Event {
    int64_t wall_ms;
    int32_t kind;
    int32_t err;
    uint16_t port;
    char ip[64];
    char host[128];
};
constexpr int kV148Cap = 512;

struct JavaIoRecord {
    char path[192];
    char op[8];
    int err;
    int flags;
};
constexpr int JAVA_IO_RECENT_CAP = 32;

// seccomp 模块表 / tid 状态 / SEGV 保护槽 / 诊断根快照（原匿名 namespace 内类型，T1 移出以便 extern）
struct NvTidSlot {
    volatile pid_t tid;
    volatile int depth;
};
struct SegvwSlot {
    struct sigaction saved;
    volatile int saved_valid;
    volatile unsigned long saved_kh;
    volatile unsigned long saved_kf;
    volatile unsigned long saved_km;
    volatile int saved_k_valid;
    volatile unsigned long long last_pc;
    volatile long last_tid;
    volatile int repeats;
};
struct DiagRootsStore {
    char arena[nextvm::diag::kMaxRoots * nextvm::diag::kMaxRootLen];
    nextvm::diag::Roots roots;
};
struct ScModule {
    uintptr_t lo, hi;
    char name[48];
};
struct ScTidState {
    long tid;
    int blocked_streak;
    int logged;
};

// PropTrace 常量
#define PT_MAX_NAMES 384
#define PT_NAME_LEN 96
#define PT_WINDOW_MS 15000

// 原函数指针类型
typedef int (*orig_open_t)(const char*, int, ...);
typedef int (*orig_openat_t)(int, const char*, int, ...);
typedef int (*orig_access_t)(const char*, int);
typedef int (*orig_stat_t)(const char*, struct stat*);
typedef int (*orig_lstat_t)(const char*, struct stat*);
typedef ssize_t (*orig_readlink_t)(const char*, char*, size_t);
typedef FILE* (*orig_fopen_t)(const char*, const char*);
typedef int (*orig_system_property_get_t)(const char*, char*);
typedef int (*orig_connect_t)(int, const struct sockaddr*, socklen_t);
typedef int (*orig_getaddrinfo_t)(const char*, const char*, const struct addrinfo*, struct addrinfo**);
typedef void* (*orig_dlopen_t)(const char*, int);
typedef void* (*orig_android_dlopen_ext_t)(const char*, int, const android_dlextinfo*);
typedef void* (*orig_loader_android_dlopen_ext_t)(const char*, int, const android_dlextinfo*, const void*);
typedef int (*orig_dl_iterate_phdr_t)(int (*)(struct dl_phdr_info*, size_t, void*), void*);
typedef long (*orig_ptrace_t)(int, ...);
typedef long (*orig_syscall_t)(long, ...);
typedef pid_t (*orig_fork_t)();
typedef DIR* (*orig_opendir_t)(const char*);
typedef int (*orig_mkdir_t)(const char*, mode_t);
typedef int (*orig_mkdirat_t)(int, const char*, mode_t);
typedef int (*orig_unlink_t)(const char*);
typedef int (*orig_unlinkat_t)(int, const char*, int);
typedef int (*orig_rename_t)(const char*, const char*);
typedef void* (*orig_mmap_t)(void*, size_t, int, int, int, off_t);
typedef int (*orig_mprotect_t)(void*, size_t, int);

// ---- 变量声明（按域分区；定义顺序与定义处一致）----

// ---- 核心状态（进程/路径/诊断豁免） ----
extern std::atomic<uint64_t> g_diag_no_xlat;
extern bool g_initialized;
extern bool g_hooks_installed;
extern std::mutex g_mutex;
extern std::unordered_map<std::string, std::string> g_path_redirects;
extern std::atomic<bool> g_load_monitor;
extern std::unordered_map<std::string, std::string> g_property_spoofs;
extern std::unordered_set<std::string> g_hidden_paths;
extern NativeHookStats g_native_stats;
extern int g_spoofed_pid;
extern std::string g_spoofed_package_name;
extern std::atomic<bool> g_proc_spoof_suspended;
extern std::string g_host_data_prefix;
extern std::string g_virtual_data_root;
extern DiagRootsStore* g_diag_store;
extern std::atomic<const nextvm::diag::Roots*> g_diag_roots;

// ---- 原函数指针（GOT/PLT 保存的 real_*） ----
extern orig_open_t real_open;
extern orig_openat_t real_openat;
extern orig_access_t real_access;
extern orig_stat_t real_stat;
extern orig_lstat_t real_lstat;
extern orig_readlink_t real_readlink;
extern orig_fopen_t real_fopen;
extern orig_system_property_get_t real_system_property_get;
extern orig_connect_t real_connect;
extern orig_getaddrinfo_t real_getaddrinfo;
extern orig_dlopen_t real_dlopen;
extern orig_android_dlopen_ext_t real_android_dlopen_ext;
extern orig_loader_android_dlopen_ext_t real_loader_android_dlopen_ext;
extern orig_dl_iterate_phdr_t real_dl_iterate_phdr;
extern orig_ptrace_t real_ptrace;
extern orig_syscall_t real_syscall;
extern orig_fork_t real_fork;
extern orig_opendir_t real_opendir;
extern orig_mkdir_t real_mkdir;
extern orig_mkdirat_t real_mkdirat;
extern orig_unlink_t real_unlink;
extern orig_unlinkat_t real_unlinkat;
extern orig_rename_t real_rename;
extern orig_mmap_t real_mmap;
extern orig_mprotect_t real_mprotect;

// ---- GOT/PLT 安装 · 延迟 patch · 观察白名单 ----
extern std::mutex g_patch_req_mu;
extern std::condition_variable g_patch_req_cv;
extern std::atomic<bool> g_patch_dirty;
extern std::atomic<uint64_t> g_patch_requests;
extern std::atomic<uint64_t> g_patch_passes;
extern std::mutex g_allow_mutex;
extern std::string g_lib_allow_pkg;
extern std::string g_lib_allow_libs;
extern std::string g_lib_allow_syms;
extern std::atomic<bool> g_observe_armed;
extern std::unordered_set<uintptr_t> g_skipped_libs;
extern std::unordered_map<uintptr_t, std::string> g_skipped_names;
extern std::unordered_set<uintptr_t> g_patched_bases;
extern std::mutex g_patch_mutex;
extern void* g_orig_nativeLoad_fn;

// ---- seccomp（USR_NOTIF + SIGSYS + v8x/v9x 探针开关 + tid 槽） ----
extern bool g_v86_maps_real;
extern bool g_v87_probe_all;
extern std::atomic<bool> g_v87_window_open;
extern std::atomic<int> g_v87_mmap_logged;
extern std::atomic<bool> g_v89_window_open;
extern bool g_v89_syscall;
extern bool g_v90_bss_probe;
extern bool g_v91_probe;
extern int g_sc_maps_fd;
extern bool g_v92_probe;
extern bool g_sc_fault_witness;
extern std::atomic<long> g_v89g_mprotect_logged;
extern NvTidSlot g_tid_slots[256];
extern static NvTidSlot g_sc_tid_slots[256];
extern char g_sc_guest_pkg[128];
extern ScModule g_sc_modules[2048];
extern volatile int g_sc_module_count;
extern volatile int g_sc_log_fd;
extern volatile long g_sc_logged;
extern char g_sc_maps_raw[768 * 1024];
extern char g_sc_maps_out[768 * 1024];
extern volatile int g_sc_maps_lock;
extern bool g_sc_lean;
extern volatile sig_atomic_t g_sc_armed;
extern std::mutex g_sc_arm_mutex;
extern bool g_sc_maps_real;
extern bool g_sc_empty_filter;
extern unsigned g_sc_trap_mask;
extern ScTidState g_sc_tid_states[256];
extern int g_sc_listener_fd;
extern volatile int g_sc_mode;
extern std::atomic<long long> g_v91_fd_slots[8];
extern std::atomic<int> g_v91_fd_next;
extern pthread_mutex_t g_v91_snap_mu;
extern static NvTidSlot g_sc_tid_slots[256];
extern sigaction g_sc_prev_action;

// ---- SEGV 保护（segvw_*） ----
extern SegvwSlot g_segvw[3];
extern volatile int g_segvw_armed;
extern volatile int g_segvw_raw_mode;
extern volatile int g_segvw_stepaside_pending[3];
extern volatile long g_segvw_last_stepaside_ms;
extern volatile int g_segvw_in_handler;
extern char g_segvw_maps[512 * 1024];
extern long g_segvw_last_check_ms;

// ---- PropTrace（v32 属性读取记录） ----
extern char pt_names[PT_MAX_NAMES][PT_NAME_LEN];
extern volatile int pt_count;
extern volatile int pt_lock;
extern volatile int pt_in_trace;
extern volatile long long pt_t0_ms;
extern volatile int pt_window_closed;

// ---- 文件系统 hook 观测（FsOpStats / 环 / v148） ----
extern FsOpStats g_fs_mkdir_stats;
extern FsOpStats g_fs_opendir_stats;
extern FsOpStats g_fs_unlink_stats;
extern FsOpStats g_fs_rename_stats;
extern std::atomic<int> g_fs_logs;
extern nextvm::diag::OverwriteRing<FsRecord, FS_RECENT_CAP> g_fs_recent_ring;
extern std::mutex g_fs_recent_mu;
extern nextvm::diag::DropNewRing<V148Event, kV148Cap> g_v148_ring;

// ---- Java 层重定向（v148） ----
extern nextvm::diag::OverwriteRing<JavaIoRecord, JAVA_IO_RECENT_CAP> g_java_io_recent_ring;
extern std::mutex g_java_io_recent_mu;
extern std::atomic<bool> g_java_io_translate;
extern std::atomic<int> g_java_io_open_logs;
extern std::atomic<int> g_java_io_open_total;
extern std::atomic<int> g_java_io_diag_open;
extern std::atomic<int> g_java_io_open_fail;
extern std::atomic<int> g_java_io_translated;
extern std::atomic<int> g_java_io_fs_total;
extern std::atomic<int> g_java_io_fs_translated;
extern std::atomic<int> g_java_io_fs_fail;
extern jclass g_fd_class;
extern jmethodID g_fd_ctor;
extern jmethodID g_fd_set_int;
extern jclass g_errno_class;
extern jmethodID g_errno_ctor;
extern jclass g_nfe_class;
extern jmethodID g_nfe_ctor;
extern std::atomic<bool> g_java_io_refs_ready;

// ---- 诊断杂项 ----
extern std::atomic<int> g_dlinfo_probe;

#endif  // NEXTVM_NATIVE_STATE_H
