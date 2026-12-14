// 模块 state/：全局状态的唯一定义 TU（T1 收口；定义原文照搬自 native-hook.cpp）。
// 设计：docs/设计/设计-native目录化与模块化-20261214.md §2
#include "native_state.h"

// ---- 核心状态（进程/路径/诊断豁免） ----
std::atomic<uint64_t> g_diag_no_xlat{0};
bool g_initialized = false;
bool g_hooks_installed = false;
std::mutex g_mutex;
std::unordered_map<std::string, std::string> g_path_redirects;
std::atomic<bool> g_load_monitor{false};
std::unordered_map<std::string, std::string> g_property_spoofs;
std::unordered_set<std::string> g_hidden_paths;
NativeHookStats g_native_stats;
int g_spoofed_pid = -1;
std::string g_spoofed_package_name;
std::atomic<bool> g_proc_spoof_suspended{false};
std::string g_host_data_prefix;
std::string g_virtual_data_root;
DiagRootsStore* g_diag_store = nullptr;
std::atomic<const nextvm::diag::Roots*> g_diag_roots{nullptr};

// ---- 原函数指针（GOT/PLT 保存的 real_*） ----
orig_open_t real_open = nullptr;
orig_openat_t real_openat = nullptr;
orig_access_t real_access = nullptr;
orig_stat_t real_stat = nullptr;
orig_lstat_t real_lstat = nullptr;
orig_readlink_t real_readlink = nullptr;
orig_fopen_t real_fopen = nullptr;
orig_system_property_get_t real_system_property_get = nullptr;
orig_connect_t real_connect = nullptr;
orig_getaddrinfo_t real_getaddrinfo = nullptr;
orig_dlopen_t real_dlopen = nullptr;
orig_android_dlopen_ext_t real_android_dlopen_ext = nullptr;
orig_loader_android_dlopen_ext_t real_loader_android_dlopen_ext = nullptr;
orig_dl_iterate_phdr_t real_dl_iterate_phdr = nullptr;
orig_ptrace_t real_ptrace = nullptr;
orig_syscall_t real_syscall = nullptr;
orig_fork_t real_fork = nullptr;
orig_opendir_t real_opendir = nullptr;
orig_mkdir_t real_mkdir = nullptr;
orig_mkdirat_t real_mkdirat = nullptr;
orig_unlink_t real_unlink = nullptr;
orig_unlinkat_t real_unlinkat = nullptr;
orig_rename_t real_rename = nullptr;
orig_mmap_t real_mmap = nullptr;
orig_mprotect_t real_mprotect = nullptr;

// ---- GOT/PLT 安装 · 延迟 patch · 观察白名单 ----
std::mutex g_patch_req_mu;
std::condition_variable g_patch_req_cv;
std::atomic<bool> g_patch_dirty{false};
std::atomic<uint64_t> g_patch_requests{0};
std::atomic<uint64_t> g_patch_passes{0};
std::mutex g_allow_mutex;
std::string g_lib_allow_pkg;
std::string g_lib_allow_libs;
std::string g_lib_allow_syms;
std::atomic<bool> g_observe_armed{false};
std::unordered_set<uintptr_t> g_skipped_libs;
std::unordered_map<uintptr_t, std::string> g_skipped_names;
std::unordered_set<uintptr_t> g_patched_bases;
std::mutex g_patch_mutex;
void* g_orig_nativeLoad_fn = nullptr;

// ---- seccomp（USR_NOTIF + SIGSYS + v8x/v9x 探针开关 + tid 槽） ----
bool g_v86_maps_real = false;
bool g_v87_probe_all = false;
std::atomic<bool> g_v87_window_open{false};
std::atomic<int> g_v87_mmap_logged{0};
std::atomic<bool> g_v89_window_open{false};
bool g_v89_syscall = false;
bool g_v90_bss_probe = false;
bool g_v91_probe = false;
int g_sc_maps_fd = -1;
bool g_v92_probe = false;
bool g_sc_fault_witness = false;
std::atomic<long> g_v89g_mprotect_logged{0};
NvTidSlot g_tid_slots[256];
static NvTidSlot g_sc_tid_slots[256];
char g_sc_guest_pkg[128] = {0};
ScModule g_sc_modules[2048];
volatile int g_sc_module_count = 0;
volatile int g_sc_log_fd = -1;
volatile long g_sc_logged = 0;
char g_sc_maps_raw[768 * 1024];
char g_sc_maps_out[768 * 1024];
volatile int g_sc_maps_lock = 0;
bool g_sc_lean = false;
volatile sig_atomic_t g_sc_armed = 0;
std::mutex g_sc_arm_mutex;
bool g_sc_maps_real = false;
bool g_sc_empty_filter = false;
unsigned g_sc_trap_mask = 0x7F;
ScTidState g_sc_tid_states[256];
int g_sc_listener_fd = -1;
volatile int g_sc_mode = 0;
std::atomic<long long> g_v91_fd_slots[8];
std::atomic<int> g_v91_fd_next{0};
pthread_mutex_t g_v91_snap_mu = PTHREAD_MUTEX_INITIALIZER;
static NvTidSlot g_sc_tid_slots[256];
struct sigaction g_sc_prev_action;

// ---- SEGV 保护（segvw_*） ----
SegvwSlot g_segvw[3];
volatile int g_segvw_armed = 0;
volatile int g_segvw_raw_mode = 0;
volatile int g_segvw_stepaside_pending[3];
volatile long g_segvw_last_stepaside_ms = 0;
volatile int g_segvw_in_handler = 0;
char g_segvw_maps[512 * 1024];
long g_segvw_last_check_ms = 0;

// ---- PropTrace（v32 属性读取记录） ----
char pt_names[PT_MAX_NAMES][PT_NAME_LEN];
volatile int pt_count = 0;
volatile int pt_lock = 0;
volatile int pt_in_trace = 0;
volatile long long pt_t0_ms = -1;
volatile int pt_window_closed = 0;

// ---- 文件系统 hook 观测（FsOpStats / 环 / v148） ----
FsOpStats g_fs_mkdir_stats;
FsOpStats g_fs_opendir_stats;
FsOpStats g_fs_unlink_stats;
FsOpStats g_fs_rename_stats;
std::atomic<int> g_fs_logs{0};
nextvm::diag::OverwriteRing<FsRecord, FS_RECENT_CAP> g_fs_recent_ring;
std::mutex g_fs_recent_mu;
nextvm::diag::DropNewRing<V148Event, kV148Cap> g_v148_ring;

// ---- Java 层重定向（v148） ----
nextvm::diag::OverwriteRing<JavaIoRecord, JAVA_IO_RECENT_CAP> g_java_io_recent_ring;
std::mutex g_java_io_recent_mu;
std::atomic<bool> g_java_io_translate{false};
std::atomic<int> g_java_io_open_logs{0};
std::atomic<int> g_java_io_open_total{0};
std::atomic<int> g_java_io_diag_open{0};
std::atomic<int> g_java_io_open_fail{0};
std::atomic<int> g_java_io_translated{0};
std::atomic<int> g_java_io_fs_total{0};
std::atomic<int> g_java_io_fs_translated{0};
std::atomic<int> g_java_io_fs_fail{0};
jclass g_fd_class = nullptr;
jmethodID g_fd_ctor = nullptr;
jmethodID g_fd_set_int = nullptr;
jclass g_errno_class = nullptr;
jmethodID g_errno_ctor = nullptr;
jclass g_nfe_class = nullptr;
jmethodID g_nfe_ctor = nullptr;
std::atomic<bool> g_java_io_refs_ready{false};

// ---- 诊断杂项 ----
std::atomic<int> g_dlinfo_probe{0};

