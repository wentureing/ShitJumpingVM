/**
 * NEXTVM Native Hook Library
 *
 * PLT/GOT hooks for libc file I/O functions to implement native-level
 * path redirection for guest app file isolation.
 *
 * Hooks (installed via GOT patching):
 *   - open/openat     → redirect file paths to sandbox
 *   - access          → check sandbox path instead
 *   - stat/lstat      → stat sandbox path instead
 *   - readlink        → return sandbox path
 *   - fopen           → redirect file paths to sandbox
 *   - mmap (v87 diagnostic only) → record anonymous PROT_EXEC maps
 *     in dexvmp size range (Tier 1 probe, CM-gated)
 *
 * Architecture:
 *   Java (NativeHookBridge.kt)
 *     ↓ JNI
 *   native-hook.cpp (this file)
 *     ↓ GOT/PLT patching via dl_iterate_phdr + ELF parsing
 *   hooked libc functions ←→ original libc functions (via saved pointers)
 */

#include <limits.h>
#include <jni.h>

// 纯逻辑（无 Android/JNI 依赖）：可被 host 侧 g++ 单测编译，见 docs/架构/架构-C++测试夹具设计.md
#include "core/path_rules.h"
// 路径伪装纯逻辑（N1a 搬出）；本文件只保留绑定全局状态的薄转发
#include "core/path_spoof.h"
#include "core/diag_path.h"
// 有界诊断记录缓冲（header-only，零堆分配）：v148 / FsRecord / JavaIo 三处共用机制
#include "core/diag_ring.h"
// GOT patch 纯计算（指针归一化 / 动态段解析 / 重定位遍历），host 可测
#include "core/got_patch.h"
// /proc spoof 纯逻辑（路径判定 / status-stat-maps 文本变换），host 可测
#include "core/proc_spoof.h"
// 跨 TU 共享的类型与状态（N-1）；定义仍在本文件，声明在 state.h
#include "state.h"

// 诊断 marker 合并数组容量（三张表之和的量级；超出会被截断，不影响正确性）
constexpr int kDiagMarkerCapacity = 64;
// 命中"诊断前缀豁免"的 open 次数（供 hook stats 观测）
std::atomic<uint64_t> g_diag_no_xlat{0};
// 库级 patch 作用域判定（N2-A 搬出）；本文件只保留日志文本与计数
#include "core/lib_filter.h"
// 库名匹配纯逻辑（basename / 尾匹配），host 可测
#include "core/lib_name.h"
#include "core/observe_filter.h"
// 诊断白名单（由 core/common/src/main/resources/diag_channels.tsv 生成，勿手改）
#include "core/diag_channels.inc"
#include <android/log.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <time.h>
#include <link.h>
#include <elf.h>
#include <dirent.h>

// Define ELF_R_SYM if not provided by NDK headers
#ifndef ELF_R_SYM
#ifdef __LP64__
#define ELF_R_SYM(info) ELF64_R_SYM(info)
#else
#define ELF_R_SYM(info) ELF32_R_SYM(info)
#endif
#endif

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdarg>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <mutex>
#include <atomic>
#include <thread>
#include <condition_variable>
#include <chrono>
#include <cerrno>
#include <signal.h>
#include <pthread.h>
#include <setjmp.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <android/dlext.h>

#ifndef SYS_memfd_create
#  if defined(__aarch64__)
#    define SYS_memfd_create 279
#  elif defined(__arm__)
#    define SYS_memfd_create 385
#  elif defined(__x86_64__)
#    define SYS_memfd_create 319
#  endif
#endif

#ifndef MFD_CLOEXEC
#  define MFD_CLOEXEC 0x0001U
#endif

#define LOG_TAG "NextVM-Native"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// ==================== Global State ====================

static bool g_initialized = false;
static bool g_hooks_installed = false;
static std::mutex g_mutex;

// Path redirection: source prefix → target prefix
static std::unordered_map<std::string, std::string> g_path_redirects;
// 加载监视开关（由 Kotlin 的 LibAllowDefaults.LOAD_MONITOR 经 JNI 下发）。
// **初始 false**：首趟 nativeInit 早于 setupLibAllow，若初始为 true，
// libart/libdl 的槽会在"配置尚未下发"时就被打上，之后关开关也撤不回来（A/B 失效）。
static std::atomic<bool> g_load_monitor{false};

// Property spoofing: property name → spoofed value
static std::unordered_map<std::string, std::string> g_property_spoofs;

// Hidden paths: paths that should appear non-existent
static std::unordered_set<std::string> g_hidden_paths;

// ==================== 关键过程统计（插桩） ====================
// 类型 NativeHookStats 与 g_native_stats 的声明在 state.h（N-1 搬出）
NativeHookStats g_native_stats;

// /proc/self spoofing
static int g_spoofed_pid = -1;
static std::string g_spoofed_package_name;
// v86 (diagnostic only, launch112): set in nativeSpoofProcSelf when the
// sc-maps-real flag file exists and the guest is CM. When true,
// build_spoofed_maps() returns the REAL maps instead of the rewritten
// view. The flag file is removed after the round; default false.
static bool g_v86_maps_real = false;

// v87 (diagnostic only, Tier 1 mmap probe): g_v87_probe_all is set in
// nativeSpoofProcSelf when the sc-mmap-probe flag file exists (any
// guest; used for the Unicom noise run). g_v87_window_open is set by
// install_hooks_callback when a shell loader lib (libDexHelper.so or
// libdexjni.so) first appears in the link map, and stays open until
// process death. The mmap gate is: window open AND (CM guest OR probe
// flag) AND anonymous (fd == -1, MAP_ANONYMOUS) AND PROT_EXEC AND
// length in [512KB, 1MB].
static bool g_v87_probe_all = false;
static std::atomic<bool> g_v87_window_open{false};
static std::atomic<int> g_v87_mmap_logged{0};

// v89 (diagnostic only, launch115): own window flag. CM path mirrors v87
// (DexHelper/dexjni link-map entry); probe-all (noise) path opens on the
// first link-map callback so a non-CM guest can prove liveness. The NOTIF
// handler and hooked_mprotect both gate on this flag AND g_v89_syscall
// (flag file files/sc-mmap-syscall, read in sc_arm), so without the flag
// v89 code exists in the binary but never executes.
static std::atomic<bool> g_v89_window_open{false};

// v89 arm switch (global so both the hook scope and the seccomp scope
// see it): true iff files/sc-mmap-syscall existed at sc_arm time.
bool g_v89_syscall = false;

// v90 (diagnostic only, launch116): BSS probe arm switch, same shape
// as g_v89_syscall: true iff files/sc-bss-probe existed at sc_arm
// time. The callback gates on this flag at use time, so without the
// flag the v90 code exists in the binary but never executes.
bool g_v90_bss_probe = false;

// v91 (diagnostic only, launch117): NOTIF pread existence probe +
// supervisor maps snapshot, same shape as g_v89_syscall/g_v90_bss_probe:
// true iff files/sc-v91-probe existed at sc_arm time. The NOTIF
// handler gates on this flag at use time, so without the flag the
// v91 code exists in the binary but never executes. g_sc_maps_fd is
// /proc/self/maps opened in sc_arm BEFORE the filter is installed
// (the supervisor thread's own openat would trap once the filter is
// live); snapshots lseek+read it (read is not in the trap set).
bool g_v91_probe = false;
int g_sc_maps_fd = -1;
bool g_v92_probe = false;

// v106 diagnostic safety: the CM guest installs its own fault handlers and
// the old SEGV witness re-installed/chained over them. That made a real
// Bitmap/Parcel fault recurse through the witness and hide the original
// tombstone. The witness and signal-channel interception are now opt-in
// through files/sc-enable-fault-witness.
bool g_sc_fault_witness = false;

// v57: while true, /proc/self spoofing is suspended and hooked readers
// get the real content. Opened around the CM guest's bind: the SecNeo
// mini-linker stub (libDexHelper.so) parses the real /proc/self/maps
// in its constructor to resolve libc symbols (sscanf) and locate its
// own image; the spoofed maps silently abort its registration chain,
// leaving every H.* native unregistered.
static std::atomic<bool> g_proc_spoof_suspended{false};

// Host package data dir prefix
static std::string g_host_data_prefix;

// Virtual data root
static std::string g_virtual_data_root;

// ==================== Original Function Pointers ====================

typedef int (*orig_open_t)(const char*, int, ...);
typedef int (*orig_openat_t)(int, const char*, int, ...);
typedef int (*orig_access_t)(const char*, int);
typedef int (*orig_stat_t)(const char*, struct stat*);
typedef int (*orig_lstat_t)(const char*, struct stat*);
typedef ssize_t (*orig_readlink_t)(const char*, char*, size_t);
typedef FILE* (*orig_fopen_t)(const char*, const char*);
typedef int (*orig_system_property_get_t)(const char*, char*);

static orig_open_t real_open = nullptr;
static orig_openat_t real_openat = nullptr;
static orig_access_t real_access = nullptr;
static orig_stat_t real_stat = nullptr;
static orig_lstat_t real_lstat = nullptr;
static orig_readlink_t real_readlink = nullptr;
static orig_fopen_t real_fopen = nullptr;
static orig_system_property_get_t real_system_property_get = nullptr;

typedef int (*orig_connect_t)(int, const struct sockaddr*, socklen_t);
typedef int (*orig_getaddrinfo_t)(const char*, const char*,
                                  const struct addrinfo*,
                                  struct addrinfo**);

static orig_connect_t real_connect = nullptr;
static orig_getaddrinfo_t real_getaddrinfo = nullptr;

typedef void* (*orig_dlopen_t)(const char*, int);
typedef void* (*orig_android_dlopen_ext_t)(const char*, int, const android_dlextinfo*);
// libdl 的 __loader_* 比公开版多一个 caller_addr 参数（bionic libdl.cpp 的薄封装签名）
typedef void* (*orig_loader_android_dlopen_ext_t)(
    const char*, int, const android_dlextinfo*, const void*);

static orig_dlopen_t real_dlopen = nullptr;
static orig_android_dlopen_ext_t real_android_dlopen_ext = nullptr;
static orig_loader_android_dlopen_ext_t real_loader_android_dlopen_ext = nullptr;

// Defined in the GOT/PLT section below: re-runs the patch pass so that
// libraries loaded after nativeInit (e.g. a packer shell's .so brought in
// via System.loadLibrary) receive the same GOT hooks as startup libraries.
static void patch_newly_loaded_libraries();
// F1+F2：在 dlopen 返回点同步 patch 刚加载的那一个库。
// 返回值区分"该投异步"（kLocked）与"不该投"（kNotFound）——后者多为 dex/已 patch 的加载。
enum class JustLoadedResult { kPatched, kLocked, kNotFound };
static JustLoadedResult patch_just_loaded(const char* filename);

// ==================== 异步 patch 请求（2026-11-29） ====================
//
// `dlopen` 的返回点被 GPU 初始化(EGL/GLES)、ART native 库加载、WebView 共享，
// 在那个线程上做"遍历 8000 库 + 多次 mprotect + 持锁"会打乱调用方时序
// （实测：探针 UiProbe 触发 enableHardwareAcceleration → nCreateProxy 卡死 → 崩溃）。
//
// 因此 hook 内只置 dirty + notify（µs 级），由专用线程统一执行 pass。
// 新库被 patch 的延迟 ≈ 线程唤醒时间（几十 µs），不是轮询间隔。
static std::mutex g_patch_req_mu;
static std::condition_variable g_patch_req_cv;
static std::atomic<bool> g_patch_dirty{false};
static std::atomic<uint64_t> g_patch_requests{0};   // 观测：hook 触发了多少次
static std::atomic<uint64_t> g_patch_passes{0};     // 观测：线程实际执行了多少次

/** hook 内调用：只置位 + 唤醒，成本恒定。 */
// 去抖窗口：app 启动会连续 dlopen 数百个库，若一请求一趟 pass（每趟遍历 ~1.9 万库）
// 实测 44 趟只新增 3 个库（93% 空跑）。
// 固定 50ms 窗口只能合并"同一瞬间"的请求（实测 merged=4、仍有 20/22 空跑），
// 所以改成"安静窗口"：等到连续 kPatchQuietMs 没有新请求再开跑，总等待不超过 kPatchMaxWaitMs。
constexpr int kPatchQuietMs = 50;
constexpr int kPatchMaxWaitMs = 300;

static void request_patch_pass() {
    g_patch_requests.fetch_add(1, std::memory_order_relaxed);
    // 已有未处理的请求：本请求被合并进同一趟 pass，不必重复唤醒
    if (g_patch_dirty.exchange(true, std::memory_order_acq_rel)) {
        g_native_stats.patch_merged.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_patch_req_cv.notify_one();
}

/** 图形栈库加载：其 patch 恒为 skip（classify_lib 判 kGraphicsStack），
 *  触发 pass 只会白遍历 8000 库，且在图形初始化的敏感窗口内 —— 直接不触发。 */
static bool is_graphics_load(const char* filename) {
    if (filename == nullptr) return false;
    return strstr(filename, "libEGL") != nullptr ||
           strstr(filename, "libGLES") != nullptr ||
           strstr(filename, "GLESv") != nullptr ||
           strstr(filename, "vulkan") != nullptr ||
           strstr(filename, "adreno") != nullptr ||
           strstr(filename, "llvm-glnext") != nullptr;
}

// ==================== Path Redirection Logic ====================

// 纯逻辑在 core/path_rules.{h,cpp}（可 host 单测）；这里只做薄包装 + 全局状态绑定。
// 语义必须与 Java 侧 NativeHookBridge.translatePath 一致（共用 golden 向量，见
// core/hook/src/test/resources/golden/path_vectors.tsv）。

/**
 * Check if a path is hidden.
 */
static bool is_path_hidden(const char* path) {
    if (path == nullptr) return false;
    return nextvm::path::is_path_hidden(g_hidden_paths, std::string(path));
}

/**
 * Check if a path needs redirection and return the redirected path.
 * Returns empty string if no redirection needed.
 */
// 诊断路径前缀快照：整体换指针，读路径无锁。配置变更极低频，旧快照不释放可接受。
namespace {
struct DiagRootsStore {
    char arena[nextvm::diag::kMaxRoots * nextvm::diag::kMaxRootLen];
    nextvm::diag::Roots roots;
};
DiagRootsStore* g_diag_store = nullptr;                 // 仅写路径（bind 线程）使用
std::atomic<const nextvm::diag::Roots*> g_diag_roots{nullptr};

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
}  // namespace

static std::string redirect_path(const char* path) {
    if (path == nullptr || path[0] == '\0') return "";
    // 诊断路径豁免：命中前缀 => 永不翻译（返回空即"不翻译"，所有调用方自动受益）。
    // 说明见 docs/输出/变更/20261128-分层开关与日志配置计划.md §4.1
    if (classify_diag_path(path) == nextvm::diag::DiagPathKind::kNoTranslate) {
        g_diag_no_xlat.fetch_add(1, std::memory_order_relaxed);
        return "";
    }
    // 规则匹配 + 等价族兜底都在 core/path_spoof.cpp（N1a 搬出）。
    return nextvm::spoof::redirect_path_with_alias(g_path_redirects, std::string(path));
}

/**
 * Check if a path is a /proc/self path that needs spoofing.
 */
static bool is_proc_self_path(const char* path) {
    if (path == nullptr) return false;
    return strncmp(path, "/proc/self/", 11) == 0;
}

// ==================== Hook Implementations ====================

// ==================== /proc/self Spoof Content ====================
// 路径判定与文本变换在 core/proc_spoof（R2-2 搬出）；本文件只留 IO 与 fd 构造。
// 用别名保持既有调用点的写法不变（枚举的唯一实现在 core）。
using ProcSpoofKind = nextvm::procspoof::Kind;
constexpr ProcSpoofKind PROC_SPOOF_NONE = ProcSpoofKind::kNone;
constexpr ProcSpoofKind PROC_SPOOF_CMDLINE = ProcSpoofKind::kCmdline;
constexpr ProcSpoofKind PROC_SPOOF_MAPS = ProcSpoofKind::kMaps;
constexpr ProcSpoofKind PROC_SPOOF_COMM = ProcSpoofKind::kComm;
constexpr ProcSpoofKind PROC_SPOOF_STATUS = ProcSpoofKind::kStatus;
constexpr ProcSpoofKind PROC_SPOOF_STAT = ProcSpoofKind::kStat;

// path_spoof 的门面：只保留仍有调用点的（maps_line_visible / synthetic_* / transform_maps_line
// 在 R2-2 之后已无调用点，随本批删除）。
static bool rewrite_virtual_path(const std::string& path, std::string& out,
                                 bool* host_fallback = nullptr) {
    return nextvm::spoof::rewrite_virtual_path(g_spoofed_package_name, path, out,
                                               host_fallback);
}

static std::string build_spoofed_maps() {
    // v86: CM guest + flag file -> REAL maps, untransformed (control
    // experiment, launch112). Covers both guest-side readers (open
    // path and fopen path); the supervisor memfd path already honors
    // the same flag via g_sc_maps_real.
    if (g_v86_maps_real &&
        g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity") {
        std::string real;
        int rfd = real_open != nullptr
                      ? real_open("/proc/self/maps", O_RDONLY)
                      : -1;
        if (rfd >= 0) {
            char buf[4096];
            ssize_t n;
            while ((n = read(rfd, buf, sizeof(buf))) > 0) {
                real.append(buf, static_cast<size_t>(n));
            }
            close(rfd);
        }
        return real;
    }
    // 读文件留在这里；逐行变换与计数在 core/proc_spoof（R2-2 搬出）。
    std::string real;
    int fd = real_open != nullptr ? real_open("/proc/self/maps", O_RDONLY) : -1;
    if (fd < 0) return real;
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        real.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    if (real.empty()) return real;

    const auto t = nextvm::procspoof::transform_maps_text(real, g_spoofed_package_name);
    g_native_stats.maps_lines.fetch_add(t.lines, std::memory_order_relaxed);
    g_native_stats.maps_hidden.fetch_add(t.hidden, std::memory_order_relaxed);
    return t.text;
}

/**
 * Build the spoofed /proc/self/status: the real content with only the
 * Name line replaced. In a guest process Name reads "m.nextvm.app:p0";
 * replace it with the guest's comm (package truncated to 15 chars,
 * consistent with the comm spoof). Uid and TracerPid are kept real so
 * the content stays consistent with getuid() and with the actual
 * (untraced) state — the Java layer's fabricated Uid is NOT reused.
 */
static std::string read_whole_file(const char* path) {
    std::string content;
    int fd = real_open != nullptr ? real_open(path, O_RDONLY) : -1;
    if (fd < 0) return content;
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        content.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return content;
}

static std::string build_spoofed_status(const char* src_path = nullptr) {
    const std::string content = read_whole_file(
        src_path != nullptr ? src_path : "/proc/self/status");
    // 文本变换在 core/proc_spoof（R2-2 搬出）
    return nextvm::procspoof::patch_status_text(content,
                                                g_spoofed_package_name.substr(0, 15));
}

/**
 * Build the spoofed /proc/<pid>/stat (also serves task/<main-tid>/stat):
 * the real content with the parenthesised comm field replaced by the
 * guest's comm. Every other field (pid, timings, sizes) stays real.
 */
static std::string build_spoofed_stat(const char* src_path = nullptr) {
    const std::string content = read_whole_file(
        src_path != nullptr ? src_path : "/proc/self/stat");
    // 文本变换在 core/proc_spoof（R2-2 搬出）
    return nextvm::procspoof::patch_stat_text(content,
                                              g_spoofed_package_name.substr(0, 15));
}

/**
 * Classify a path as a spoofable /proc file (cmdline/maps/comm) for this
 * process — matches both /proc/self/<file> and /proc/<own-pid>/<file>.
 * Returns PROC_SPOOF_NONE when no spoofing applies (including when the
 * Java side never armed spoofing via nativeSpoofProcSelf).
 */
static ProcSpoofKind match_proc_spoof(const char* path) {
    nextvm::procspoof::MatchParams p;
    p.path = path;
    p.armed_pkg = g_spoofed_package_name.c_str();
    p.armed_pid = static_cast<long>(g_spoofed_pid);
    p.self_pid = static_cast<long>(getpid());
    p.suspended = g_proc_spoof_suspended.load(std::memory_order_relaxed);
    return nextvm::procspoof::match(p);
}

static bool write_all_fd(int fd, const char* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

/**
 * Create an anonymous in-memory fd pre-filled with the spoofed content
 * for the given /proc file, positioned at offset 0. Falls back to a
 * tmpfile when memfd is unavailable. Returns -1 on failure.
 */
static int make_proc_spoof_fd(ProcSpoofKind kind, const char* src_path = nullptr) {
    int fd = -1;
#ifdef SYS_memfd_create
    fd = static_cast<int>(syscall(SYS_memfd_create, "proc", MFD_CLOEXEC));
#endif
    FILE* tmp = nullptr;
    if (fd < 0) {
        tmp = tmpfile();
        if (tmp == nullptr) return -1;
        fd = fileno(tmp);
    }

    bool ok = true;
    if (kind == PROC_SPOOF_CMDLINE) {
        ok = write_all_fd(fd, g_spoofed_package_name.c_str(),
                          g_spoofed_package_name.length() + 1);
    } else if (kind == PROC_SPOOF_COMM) {
        std::string comm = g_spoofed_package_name.substr(0, 15) + "\n";
        ok = write_all_fd(fd, comm.c_str(), comm.length());
    } else if (kind == PROC_SPOOF_MAPS) {
        std::string content = build_spoofed_maps();
        ok = !content.empty() && write_all_fd(fd, content.data(), content.size());
    } else if (kind == PROC_SPOOF_STATUS) {
        std::string content = build_spoofed_status(src_path);
        ok = !content.empty() && write_all_fd(fd, content.data(), content.size());
    } else if (kind == PROC_SPOOF_STAT) {
        std::string content = build_spoofed_stat(src_path);
        ok = !content.empty() && write_all_fd(fd, content.data(), content.size());
    }

    if (!ok) {
        if (tmp != nullptr) fclose(tmp); else close(fd);
        return -1;
    }

    lseek(fd, 0, SEEK_SET);
    if (tmp != nullptr) {
        // dup so the caller owns an fd independent of the tmpfile's FILE;
        // the shared offset was just rewound to 0.
        int out = dup(fd);
        fclose(tmp);
        fd = out;
    }

    if (fd >= 0) {
        g_native_stats.spoof_calls.fetch_add(1, std::memory_order_relaxed);
        static int logged_cmdline = 0, logged_maps = 0, logged_comm = 0, logged_status = 0, logged_stat = 0;
        int* counter = &logged_cmdline;
        const char* name = "cmdline";
        if (kind == PROC_SPOOF_MAPS) { counter = &logged_maps; name = "maps"; }
        else if (kind == PROC_SPOOF_COMM) { counter = &logged_comm; name = "comm"; }
        else if (kind == PROC_SPOOF_STATUS) { counter = &logged_status; name = "status"; }
        else if (kind == PROC_SPOOF_STAT) { counter = &logged_stat; name = "stat"; }
        if (*counter < 3) {
            (*counter)++;
            LOGI("open: served spoofed /proc/self/%s (pkg=%s)", name,
                 g_spoofed_package_name.c_str());
        }
    }
    return fd;
}

/**
 * Hooked open() — redirects file paths to sandbox, hides paths.
 */
// ---- 临时取证（2026-11-28）：定位 WebView 的读取者 ----
// 仅在 NS_HOOK_OPEN_DIAG=1 的诊断构建里使用：记录"谁 open 了 wvprobe 文件"。
// 日志用 raw syscall 写，避免递归进 hook；路径过滤用 strstr，常规 I/O 只多两次比较。
// 运行时开关：debug.nextvm.openDiag=1（诊断后关闭；不设编译宏，避免改 CMake）
static bool ns_open_diag_enabled() {
    static int cached = -1;
    if (cached < 0) {
        char v[PROP_VALUE_MAX] = {0};
        __system_property_get("debug.nextvm.openDiag", v);
        cached = (v[0] == '1') ? 1 : 0;
    }
    return cached != 0;
}

// G3 白名单（2026-11-28）：包级 + 库级，pkg 先于 lib。配置走系统属性，逗号分隔：
// G3 白名单由**管理器在 bind 前下发**（nativeSetLibAllow），不读系统属性。
// 保护锁只在下发时拿；读路径（patch_library_got）本身是低频（每次 dlopen）。
static std::mutex g_allow_mutex;
static std::string g_lib_allow_pkg;   // 允许的 guest 包名列表；空 = 不做包级限制
static std::string g_lib_allow_libs;  // 允许的库名列表；空 = 白名单未启用（零行为变化）
static std::string g_lib_allow_syms;  // 允许的符号列表；空 = 退化为 open/openat

// 2026-12-14：observe-only 快路径 —— 只有 PKG_ALLOW 命中的 guest 才置位。
// 未置位时 ns_observe_only 只做一次 atomic load（避免非观测 guest 的热路径 dladdr）。
static std::atomic<bool> g_observe_armed{false};

// 因"白名单尚未下发"而被跳过的库：下发后由 repatch_loaded_libs() 重评
static std::unordered_set<uintptr_t> g_skipped_libs;
static std::unordered_map<uintptr_t, std::string> g_skipped_names;

// 调用方需持 g_allow_mutex
static bool ns_lib_allow_hit_locked(const char* lib_name) {
    if (lib_name == nullptr || g_lib_allow_libs.empty()) return false;
    if (!g_lib_allow_pkg.empty() && g_spoofed_package_name.empty()) return false;
    if (!g_lib_allow_pkg.empty() &&
        !nextvm::libfilter::list_matches(g_lib_allow_pkg.c_str(),
                                         g_spoofed_package_name.c_str()))
        return false;
    return nextvm::libfilter::list_matches(g_lib_allow_libs.c_str(), lib_name);
}

static bool ns_lib_allow_hit(const char* lib_name) {
    std::lock_guard<std::mutex> lock(g_allow_mutex);
    return ns_lib_allow_hit_locked(lib_name);
}

// 白名单是否已下发（未下发 ⇒ 完全走原四级判据，零行为变化）
static bool ns_lib_allow_configured() {
    std::lock_guard<std::mutex> lock(g_allow_mutex);
    return !g_lib_allow_libs.empty();
}

// 白名单库只 patch 允许的符号（默认 open/openat），避免替换整张 PLT。
static bool ns_allow_symbol(const char* sym_name) {
    std::lock_guard<std::mutex> lock(g_allow_mutex);
    if (!g_lib_allow_syms.empty())
        return nextvm::libfilter::list_exact(g_lib_allow_syms.c_str(), sym_name);
    return strcmp(sym_name, "open") == 0 || strcmp(sym_name, "openat") == 0;
}
static void diag_caller(void* ret_addr, char* buf, size_t len);
static void wv_read_trace(const char* fn, const char* path, int fd, int err, void* caller_ret) {
    if (path == nullptr) return;
    if (!nextvm::observe::path_is_observe(path, "wvprobe")) return;
    char who[128] = "?";
    diag_caller(caller_ret, who, sizeof(who));
    char line[640];
    int n = snprintf(line, sizeof(line), "%s pid=%d tid=%d fd=%d err=%d who=%s path=%s\n",
                     fn, getpid(), gettid(), fd, err, who, path);
    if (n <= 0) return;
    int f = static_cast<int>(syscall(SYS_openat, AT_FDCWD,
            "/data/user/0/com.nextvm.app/files/webview-read.log",
            O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644));
    if (f < 0) return;
    syscall(SYS_write, f, line, static_cast<size_t>(n));
    syscall(SYS_close, f);
}

// ---- 深挖 libjavacore：记录它调用的 I/O 变体（2026-11-28）----
// 开关 debug.nextvm.libcTrace=1（默认关，零开销）；只在 caller 含 libjavacore
// 或路径含 font/system/apex 时落 files/libc-trace.log。
static bool ns_libc_trace_enabled() {
    static int cached = -1;
    if (cached < 0) {
        char v[PROP_VALUE_MAX] = {0};
        __system_property_get("debug.nextvm.libcTrace", v);
        cached = (v[0] == '1') ? 1 : 0;
    }
    return cached != 0;
}

static void ns_trace_libc_call(const char* fn, int dirfd, const char* path, int flags,
                               int ret, int err, void* caller_ret,
                               const char* actual = nullptr) {
    if (!ns_libc_trace_enabled() || path == nullptr) return;
    char who[128] = "?";
    if (caller_ret != nullptr) diag_caller(caller_ret, who, sizeof(who));
    const bool byJavacore = strstr(who, "libjavacore") != nullptr;
    // 过滤：guest 数据路径也必须记录（否则无法判断"某次 open 到底有没有被翻译"）。
    const bool interesting = byJavacore || strstr(who, "libprobe") != nullptr ||
                             strstr(path, "font") != nullptr ||
                             strstr(path, "/system/") != nullptr ||
                             strstr(path, "/apex/") != nullptr ||
                             strstr(path, "vsandbox") != nullptr ||
                             strstr(path, "external_data") != nullptr ||
                             strstr(path, "external_files") != nullptr ||
                             strstr(path, "/data/data/") != nullptr ||
                             strstr(path, "/data/user/") != nullptr;
    if (!interesting) return;
    // translated=1 表示路径被改写；actual 给出改写后的目标（诊断"翻译后是否可达"）。
    const bool translated = actual != nullptr && strcmp(actual, path) != 0;
    char line[1024];
    int n = snprintf(line, sizeof(line),
                     "%s dirfd=%d pid=%d tid=%d ret=%d err=%d flags=0x%x who=%s translated=%d "
                     "path=%s actual=%s rules=%zu\n",
                     fn, dirfd, getpid(), gettid(), ret, err, flags, who,
                     translated ? 1 : 0, path, translated ? actual : "-",
                     g_path_redirects.size());
    if (n <= 0) return;
    int f = static_cast<int>(syscall(SYS_openat, AT_FDCWD,
            "/data/user/0/com.nextvm.app/files/libc-trace.log",
            O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644));
    if (f < 0) return;
    syscall(SYS_write, f, line, static_cast<size_t>(n));
    syscall(SYS_close, f);
}

// 只有"可能被 patch"的库才值得触发一趟 pass。
// 系统库/容器自身在 patch_library_got 里恒 skip，为它们触发 pass 只是白跑一次全量遍历
// （实测 late_passes=21~44 而真正新增的库只有 2~3 个）。
static bool should_request_pass_for(const char* dlopen_name) {
    if (dlopen_name == nullptr || dlopen_name[0] == '\0') return false;  // dlopen(NULL)
#ifndef NS_HOOK_SYSTEM_LIBS
#define NS_HOOK_SYSTEM_LIBS 0
#endif
    const nextvm::libfilter::Verdict verdict =
        nextvm::libfilter::classify_lib(dlopen_name, NS_HOOK_SYSTEM_LIBS != 0);
    if (verdict.decision == nextvm::libfilter::Decision::kSkip) {
        // 例外：加载监视名单（libart/libdl 的加载入口）必须继续，否则 M1/M2 永远打不上
        return nextvm::libfilter::should_process_lib(
            dlopen_name, verdict.decision, verdict.reason,
            g_load_monitor.load(std::memory_order_relaxed), ns_open_diag_enabled(),
            ns_lib_allow_hit(dlopen_name));
    }
    return true;
}

// v150-步骤0：验证能否绕过全量遍历直接定位单库的加载基址。
// dlinfo 不在 NDK 公开头文件里（bionic 未导出声明），所以用 dlsym 运行时解析；
// 取不到就记 UNAVAILABLE，回退时再考虑 dl_iterate_phdr 尾匹配。
// 只观测、不改逻辑；只记录 app 库（/data/app、/virtual、libprobe），避免刷屏。
#ifndef RTLD_DI_LINKMAP
#define RTLD_DI_LINKMAP 2
#endif
static void ns_write_diag_line(const char* file, const char* line);
static std::atomic<int> g_dlinfo_probe{0};

typedef int (*DiDlinfoFn)(void* handle, int request, void* info);

static DiDlinfoFn resolve_dlinfo() {
    static DiDlinfoFn fn = reinterpret_cast<DiDlinfoFn>(dlsym(RTLD_DEFAULT, "dlinfo"));
    return fn;
}

static void diag_probe_dlinfo(void* handle, const char* filename) {
    if (handle == nullptr || filename == nullptr) return;
    const bool interesting = strstr(filename, "/data/app/") != nullptr ||
                             strstr(filename, "/virtual/") != nullptr ||
                             strstr(filename, "libprobe") != nullptr;
    if (!interesting) return;
    if (g_dlinfo_probe.fetch_add(1, std::memory_order_relaxed) >= 24) return;

    char line[512];
    DiDlinfoFn fn = resolve_dlinfo();
    if (fn == nullptr) {
        snprintf(line, sizeof(line), "dlinfo-probe UNAVAILABLE file=%s\n", filename);
        ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        return;
    }
    struct link_map* lm = nullptr;
    if (fn(handle, RTLD_DI_LINKMAP, static_cast<void*>(&lm)) == 0 && lm != nullptr) {
        snprintf(line, sizeof(line), "dlinfo-probe ok file=%s base=0x%llx name=%s\n",
                 filename,
                 static_cast<unsigned long long>(static_cast<uintptr_t>(lm->l_addr)),
                 lm->l_name != nullptr ? lm->l_name : "(null)");
    } else {
        snprintf(line, sizeof(line), "dlinfo-probe FAILED file=%s errno=%d\n", filename, errno);
    }
    ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
}

// libjavacore 的 PLT I/O 符号：我们 hook 到的 vs 没 hook 到的（一次写盘）
static std::unordered_set<std::string>& javacore_hooked_syms() {    static std::unordered_set<std::string> s;
    return s;
}
static std::unordered_set<std::string>& javacore_unhooked_syms() {
    static std::unordered_set<std::string> s;
    return s;
}
static void ns_write_diag_line(const char* file, const char* line) {
    if (file == nullptr || line == nullptr) return;
    int f = static_cast<int>(syscall(SYS_openat, AT_FDCWD, file,
            O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644));
    if (f < 0) return;
    syscall(SYS_write, f, line, strlen(line));
    syscall(SYS_close, f);
}
static void javacore_dump_io_syms(const char* lib_name) {
    if (lib_name == nullptr || strstr(lib_name, "libjavacore") == nullptr) return;
    static bool dumped = false;
    if (dumped) return;
    dumped = true;
    std::string hs, us;
    for (const auto& s : javacore_hooked_syms()) { if (!hs.empty()) hs += ","; hs += s; }
    for (const auto& s : javacore_unhooked_syms()) { if (!us.empty()) us += ","; us += s; }
    std::string line = "javacore PLT I/O: hooked=[" + hs + "] unhooked=[" + us + "]\n";
    ns_write_diag_line("/data/user/0/com.nextvm.app/files/libc-trace.log", line.c_str());
    LOGI("%s", line.c_str());
}

// 2026-12-14：只观测不修改 —— 白名单观测库（libwebviewchromium）的调用跳过所有 translate
// （is_path_hidden / proc spoof / redirect_path），只做 trace 并原样调用 real_*。
// 目的：libcTrace / wv_read_trace 能看到 WebView 的 open/stat/readlink，但不改变它的行为。
static bool ns_observe_only(void* caller_ret) {
    // 快路径（非观测 guest）：一次 atomic load 就退出（无 dladdr、无锁）
    if (!g_observe_armed.load(std::memory_order_relaxed)) return false;
    if (caller_ret == nullptr) return false;
    char who[128] = "?";
    diag_caller(caller_ret, who, sizeof(who));
    std::string libs;
    {
        std::lock_guard<std::mutex> lock(g_allow_mutex);
        libs = g_lib_allow_libs;
    }
    return nextvm::observe::caller_is_observe_lib(who, libs.c_str());
}

static int hooked_open(const char* path, int flags, ...) {
    if (ns_observe_only(__builtin_return_address(0))) {
        int r;
        if (flags & O_CREAT) {
            va_list args;
            va_start(args, flags);
            mode_t mode = static_cast<mode_t>(va_arg(args, int));
            va_end(args);
            r = real_open(path, flags, mode);
        } else {
            r = real_open(path, flags);
        }
        wv_read_trace("open", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
        ns_trace_libc_call("open", -1, path, flags, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    // Check hidden paths
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    // Serve spoofed /proc/self files — packer shells read cmdline/maps
    // via open() during their environment checks, long before any Java
    // code runs. Only fopen() was spoofed previously, which native code
    // rarely uses.
    if ((flags & O_ACCMODE) == O_RDONLY) {
        ProcSpoofKind kind = match_proc_spoof(path);
        if (kind != PROC_SPOOF_NONE) {
            int fd = make_proc_spoof_fd(kind, path);
            if (fd >= 0) return fd;
        }
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    if (!redirected.empty()) {
        LOGD("open: %s -> %s", path, actual_path);
    }

    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode_t mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
        int r = real_open(actual_path, flags, mode);
        wv_read_trace("open", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
        ns_trace_libc_call("open", -1, path, flags, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), actual_path);
        return r;
    }
    int r = real_open(actual_path, flags);
    wv_read_trace("open", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
    ns_trace_libc_call("open", -1, path, flags, r, r < 0 ? errno : 0,
                        __builtin_return_address(0), actual_path);
    return r;
}

/**
 * Hooked openat() — redirects file paths to sandbox, hides paths.
 */
static int hooked_openat(int dirfd, const char* path, int flags, ...) {
    if (ns_observe_only(__builtin_return_address(0))) {
        int r;
        if (flags & O_CREAT) {
            va_list args;
            va_start(args, flags);
            mode_t mode = static_cast<mode_t>(va_arg(args, int));
            va_end(args);
            r = real_openat(dirfd, path, flags, mode);
        } else {
            r = real_openat(dirfd, path, flags);
        }
        wv_read_trace("openat", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
        ns_trace_libc_call("openat", dirfd, path, flags, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    // Serve spoofed /proc/self files for absolute paths (dirfd is
    // ignored for absolute paths by the kernel anyway).
    if (path != nullptr && path[0] == '/' && (flags & O_ACCMODE) == O_RDONLY) {
        ProcSpoofKind kind = match_proc_spoof(path);
        if (kind != PROC_SPOOF_NONE) {
            int fd = make_proc_spoof_fd(kind, path);
            if (fd >= 0) return fd;
        }
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    if (!redirected.empty()) {
        LOGD("openat: %s -> %s", path, actual_path);
    }

    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode_t mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
        int r = real_openat(dirfd, actual_path, flags, mode);
        wv_read_trace("openat", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
        ns_trace_libc_call("openat", dirfd, path, flags, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), actual_path);
        return r;
    }
    int r = real_openat(dirfd, actual_path, flags);
    wv_read_trace("openat", path, r, r < 0 ? errno : 0, __builtin_return_address(0));
    ns_trace_libc_call("openat", dirfd, path, flags, r, r < 0 ? errno : 0,
                        __builtin_return_address(0), actual_path);
    return r;
}

/**
 * Hooked access() — checks sandbox path instead, hides paths.
 */
static int hooked_access(const char* path, int mode) {
    if (ns_observe_only(__builtin_return_address(0))) {
        const int r = real_access(path, mode);
        ns_trace_libc_call("access", -1, path, mode, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    const int r = real_access(actual_path, mode);
    ns_trace_libc_call("access", -1, path, mode, r, r < 0 ? errno : 0,
                        __builtin_return_address(0), actual_path);
    return r;
}

/**
 * Hooked stat() — stats sandbox path instead, hides paths.
 */
static int hooked_stat(const char* path, struct stat* buf) {
    if (ns_observe_only(__builtin_return_address(0))) {
        const int r = real_stat(path, buf);
        ns_trace_libc_call("stat", -1, path, 0, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    const int r = real_stat(actual_path, buf);
    ns_trace_libc_call("stat", -1, path, 0, r, r < 0 ? errno : 0,
                        __builtin_return_address(0), actual_path);
    return r;
}

/**
 * Hooked lstat() — lstats sandbox path instead, hides paths.
 */
static int hooked_lstat(const char* path, struct stat* buf) {
    if (ns_observe_only(__builtin_return_address(0))) {
        const int r = real_lstat(path, buf);
        ns_trace_libc_call("lstat", -1, path, 0, r, r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    const int r = real_lstat(actual_path, buf);
    ns_trace_libc_call("lstat", -1, path, 0, r, r < 0 ? errno : 0,
                        __builtin_return_address(0), actual_path);
    return r;
}

/**
 * Hooked readlink() — returns sandbox path instead.
 */
static ssize_t hooked_readlink(const char* path, char* buf, size_t bufsiz) {
    if (ns_observe_only(__builtin_return_address(0))) {
        const ssize_t r = real_readlink(path, buf, bufsiz);
        ns_trace_libc_call("readlink", -1, path, 0, static_cast<int>(r), r < 0 ? errno : 0,
                            __builtin_return_address(0), path);
        return r;
    }
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return -1;
    }

    // Spoof /proc/self/exe
    if (is_proc_self_path(path) && strcmp(path, "/proc/self/exe") == 0 &&
        !g_spoofed_package_name.empty()) {
        // Return a fake exe path
        std::string fake = "/system/bin/app_process64";
        size_t len = fake.length();
        if (len > bufsiz) len = bufsiz;
        memcpy(buf, fake.c_str(), len);
        return static_cast<ssize_t>(len);
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    ssize_t n = real_readlink(actual_path, buf, bufsiz);
    // When spoofing is armed, rewrite the RESULT if it names a virtual
    // path. Directory enumerators learn the world from readlink targets
    // (above all the /proc/*/fd symlink walk a packer shell performs),
    // not from the paths passed in — fd targets must not leak the host
    // layout, other guests' identities, or the word "virtual".
    if (n > 0 && !g_spoofed_package_name.empty()) {
        std::string target(buf, static_cast<size_t>(n));
        std::string rewritten;
        if (rewrite_virtual_path(target, rewritten)) {
            size_t len = rewritten.length();
            if (len > bufsiz) len = bufsiz;
            memcpy(buf, rewritten.c_str(), len);
            static int logged = 0;
            if (logged < 5) {
                logged++;
                LOGI("readlink: rewrote target %s -> %s",
                     target.c_str(), rewritten.c_str());
            }
            return static_cast<ssize_t>(len);
        }
    }
    return n;
}

/**
 * Hooked fopen() — redirects file paths to sandbox, hides paths.
 */
static FILE* hooked_fopen(const char* path, const char* mode) {
    if (is_path_hidden(path)) {
        errno = ENOENT;
        return nullptr;
    }

    // Spoof /proc/<pid>/stat and /proc/<pid>/task/<tid>/{cmdline,comm,
    // status,stat} through the shared matcher — the per-file branches
    // below only cover the top-level /proc/self forms.
    {
        ProcSpoofKind kind = match_proc_spoof(path);
        if (kind == PROC_SPOOF_STAT ||
            (kind != PROC_SPOOF_NONE && strstr(path, "/task/") != nullptr)) {
            int fd = make_proc_spoof_fd(kind, path);
            if (fd >= 0) {
                FILE* f = fdopen(fd, mode != nullptr ? mode : "r");
                if (f != nullptr) return f;
                close(fd);
            }
        }
    }

    // Spoof /proc/self/cmdline
    if (is_proc_self_path(path) && strcmp(path, "/proc/self/cmdline") == 0 &&
        !g_spoofed_package_name.empty()) {
        // Create a temp file with spoofed cmdline
        FILE* tmp = tmpfile();
        if (tmp) {
            fwrite(g_spoofed_package_name.c_str(), 1, g_spoofed_package_name.length() + 1, tmp);
            fseek(tmp, 0, SEEK_SET);
            return tmp;
        }
    }

    // Spoof /proc/self/comm
    if (is_proc_self_path(path) && strcmp(path, "/proc/self/comm") == 0 &&
        !g_spoofed_package_name.empty()) {
        FILE* tmp = tmpfile();
        if (tmp) {
            std::string comm = g_spoofed_package_name.substr(0, 15) + "\n";
            fwrite(comm.c_str(), 1, comm.length(), tmp);
            fseek(tmp, 0, SEEK_SET);
            return tmp;
        }
    }

    // Spoof /proc/self/maps — guest paths rewritten to a stock-install
    // layout, host/engine lines dropped (shared with the open() path)
    if (is_proc_self_path(path) && strcmp(path, "/proc/self/maps") == 0 &&
        !g_spoofed_package_name.empty()) {
        std::string content = build_spoofed_maps();
        if (!content.empty()) {
            FILE* tmp = tmpfile();
            if (tmp) {
                fwrite(content.data(), 1, content.size(), tmp);
                fseek(tmp, 0, SEEK_SET);
                return tmp;
            }
        }
    }

    // Spoof /proc/self/status — real content, Name line replaced
    if (is_proc_self_path(path) && strcmp(path, "/proc/self/status") == 0 &&
        !g_spoofed_package_name.empty()) {
        std::string content = build_spoofed_status();
        if (!content.empty()) {
            FILE* tmp = tmpfile();
            if (tmp) {
                fwrite(content.data(), 1, content.size(), tmp);
                fseek(tmp, 0, SEEK_SET);
                return tmp;
            }
        }
    }

    std::string redirected = redirect_path(path);
    const char* actual_path = redirected.empty() ? path : redirected.c_str();

    if (!redirected.empty()) {
        LOGD("fopen: %s -> %s", path, actual_path);
    }

    return real_fopen(actual_path, mode);
}

// ==================== PropTrace (v32, diagnostic, record-only) ====================
//
// On a real device the Unicom guest, ~0.5s after process start and
// before its splash completes, enumerates the whole system property
// space (~298 distinct names in a ~150ms burst — a fingerprint
// harvest, visible as bionic's own "Access denied finding property" /
// "name length >= 31" logcat warnings). In the sandbox that sweep
// never runs, and the guest stalls before any framework IPC
// (v28/v30/v31 all zero). PropTrace records which properties the
// guest reads through this hook, in first-seen order with the
// returned value — one run shows whether the sweep starts at all
// and where the reads stop.
//
// Deliberately primitive, because this hook sits on a path everything
// uses (see the hooked_syscall emutls/malloc recursion post-mortem):
// fixed static storage, no allocation, no std:: containers, no TLS,
// no libc beyond string/memory compares and one raw clock syscall.
// A spinlock guards the table; a contended lock just skips recording.
// Emitting goes through LOGI, and liblog may itself read properties —
// an atomic in-trace counter makes such nested entries no-ops.
// Active only in guest processes (spoofed package set), for a 15s
// window from the first guest read, at most 384 distinct names.

#define PT_MAX_NAMES 384
#define PT_NAME_LEN 96
#define PT_WINDOW_MS 15000

static char pt_names[PT_MAX_NAMES][PT_NAME_LEN];
static volatile int pt_count = 0;
static volatile int pt_lock = 0;
static volatile int pt_in_trace = 0;
static volatile long long pt_t0_ms = -1;
static volatile int pt_window_closed = 0;

static long long pt_now_ms() {
    struct timespec ts;
    syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool pt_try_lock() {
    for (int i = 0; i < 4096; i++) {
        if (__atomic_exchange_n(&pt_lock, 1, __ATOMIC_ACQUIRE) == 0) return true;
    }
    return false;
}

// Returns: slot index if `name` is newly recorded, -2 if this call
// closed the window (caller emits the summary once), else -1.
static int pt_note_name(const char* name, long long* out_rel_ms) {
    if (name == nullptr || name[0] == '\0') return -1;
    if (g_spoofed_package_name.empty()) return -1;  // guest processes only
    if (__atomic_load_n(&pt_in_trace, __ATOMIC_RELAXED) > 0) return -1;
    if (!pt_try_lock()) return -1;
    int result = -1;
    long long now = pt_now_ms();
    if (pt_t0_ms < 0) pt_t0_ms = now;
    long long rel = now - pt_t0_ms;
    if (!pt_window_closed) {
        if (rel > PT_WINDOW_MS || pt_count >= PT_MAX_NAMES) {
            pt_window_closed = 1;
            result = -2;
        } else {
            bool seen = false;
            for (int i = 0; i < pt_count; i++) {
                if (strncmp(pt_names[i], name, PT_NAME_LEN) == 0) { seen = true; break; }
            }
            if (!seen) {
                strncpy(pt_names[pt_count], name, PT_NAME_LEN - 1);
                pt_names[pt_count][PT_NAME_LEN - 1] = '\0';
                *out_rel_ms = rel;
                result = pt_count++;
            }
        }
    }
    __atomic_store_n(&pt_lock, 0, __ATOMIC_RELEASE);
    return result;
}

static void pt_emit(const char* name, long long rel_ms, const char* value, int len) {
    __atomic_add_fetch(&pt_in_trace, 1, __ATOMIC_ACQUIRE);
    char vbuf[49];
    int n = 0;
    if (value != nullptr && len > 0) {
        n = len > 48 ? 48 : len;
        memcpy(vbuf, value, (size_t)n);
    }
    vbuf[n] = '\0';
    LOGI("PropTrace: +%lldms %s -> len=%d val=%s", rel_ms, name, len, vbuf);
    __atomic_sub_fetch(&pt_in_trace, 1, __ATOMIC_RELEASE);
}

static void pt_emit_summary() {
    __atomic_add_fetch(&pt_in_trace, 1, __ATOMIC_ACQUIRE);
    LOGI("PropTrace: window closed, distinct=%d", (int)pt_count);
    __atomic_sub_fetch(&pt_in_trace, 1, __ATOMIC_RELEASE);
}

/**
 * Hooked __system_property_get() — returns spoofed device properties.
 */
static int hooked_system_property_get(const char* name, char* value) {
    // PropTrace (v32): record first-seen property reads in guests.
    long long pt_rel = 0;
    int pt_slot = pt_note_name(name, &pt_rel);
    if (pt_slot == -2) pt_emit_summary();

    // Check if we have a spoofed value for this property
    if (name != nullptr && !g_property_spoofs.empty()) {
        std::string prop_name(name);
        auto it = g_property_spoofs.find(prop_name);
        if (it != g_property_spoofs.end()) {
            const std::string& spoofed = it->second;
            size_t len = spoofed.length();
            if (len > 91) len = 91; // PROP_VALUE_MAX - 1
            memcpy(value, spoofed.c_str(), len);
            value[len] = '\0';
            LOGD("property_get: %s -> %s (spoofed)", name, value);
            if (pt_slot >= 0) pt_emit(name, pt_rel, value, static_cast<int>(len));
            return static_cast<int>(len);
        }
    }

    // No spoof — call real implementation
    int r = real_system_property_get(name, value);
    if (pt_slot >= 0) pt_emit(name, pt_rel, value, r);
    return r;
}

/**
 * Hooked dlopen() — after a successful load, patch the GOTs of any
 * libraries that just arrived. Packer shells (e.g. SecNeo's
 * libDexHelper.so) are dlopen'd by the guest Application long after
 * nativeInit's one-shot patch pass; without this, none of the hooks —
 * including the /proc/self spoofing — apply to the shell's own calls.
 */
static void* hooked_dlopen(const char* filename, int flags) {
    // v141 probe: log every dlopen for the CM guest, before AND after.
    // The v140 SIGSEGV happens INSIDE real_dlopen (the .so's init), so
    // the last enter line without a matching exit line IS the crashing
    // .so. CM-gated via g_spoofed_package_name (same gate as v57).
    const bool v141 = (g_spoofed_package_name ==
                       "com.greenpoint.android.mc10086.activity");
    if (v141) {
        std::string redir = redirect_path(filename);
        LOGI("v141 dlopen enter file=%s redir=%s",
             filename != nullptr ? filename : "(null)",
             redir.empty() ? "-" : redir.c_str());
    }
    void* handle = real_dlopen != nullptr ? real_dlopen(filename, flags) : nullptr;
    if (v141) {
        LOGI("v141 dlopen exit file=%s handle=%p",
             filename != nullptr ? filename : "(null)", handle);
    }
    if (handle != nullptr) {
        diag_probe_dlinfo(handle, filename);   // v150-步骤0：验证 dlinfo 可用性
        if (g_load_monitor.load(std::memory_order_relaxed)) {
            char line[384];
            char who[96] = "?";
            diag_caller(__builtin_return_address(0), who, sizeof(who));
            snprintf(line, sizeof(line),
                     "load monitor hit exit=dlopen file=%s who=%s\n",
                     filename != nullptr ? filename : "(null)", who);
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        }
        // F1+F2：优先在返回点**同步** patch 刚加载的这一个库。
        // 注意不能再用 should_request_pass_for 门控：dlopen 的 filename 常是相对名
        // （libfoo.so），classify_lib 拿不到路径会判 kSkip，把同步路径整条挡掉。
        // 判断交给 patch_just_loaded 内部（尾匹配定位 + patch_library_got 的完整过滤链）。
        if (is_graphics_load(filename)) {
            char gline[256];
            snprintf(gline, sizeof(gline),
                     "load monitor skip graphics: %s\n",
                     filename != nullptr ? filename : "(null)");
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", gline);
        } else if (filename != nullptr && filename[0] != '\0') {
            // 只有"拿不到锁"才投异步；kNotFound 多为 dex/已 patch，投异步纯浪费
            if (patch_just_loaded(filename) == JustLoadedResult::kLocked) request_patch_pass();
        }
    }
    return handle;
}

/**
 * Hooked android_dlopen_ext() — same late-patch behavior as dlopen.
 * This is the entry point the native loader itself uses for
 * namespaced library loads (System.loadLibrary).
 */
static void* hooked_android_dlopen_ext(const char* filename, int flags,
                                       const android_dlextinfo* extinfo) {
    // v141 probe: same enter/exit logging as hooked_dlopen. This is the
    // entry point the native loader uses for System.loadLibrary, so it
    // is the one the v140 crash path goes through.
    const bool v141 = (g_spoofed_package_name ==
                       "com.greenpoint.android.mc10086.activity");
    if (v141) {
        std::string redir = redirect_path(filename);
        LOGI("v141 dlopen_ext enter file=%s redir=%s",
             filename != nullptr ? filename : "(null)",
             redir.empty() ? "-" : redir.c_str());
    }
    void* handle = real_android_dlopen_ext != nullptr
        ? real_android_dlopen_ext(filename, flags, extinfo) : nullptr;
    if (v141) {
        LOGI("v141 dlopen_ext exit file=%s handle=%p",
             filename != nullptr ? filename : "(null)", handle);
    }
    if (handle != nullptr) {
        diag_probe_dlinfo(handle, filename);   // v150-步骤0：验证 dlinfo 可用性
        // 观测：这次加载是否经由我们 patch 的加载入口被接住（M1/M2 生效的直接证据）
        if (g_load_monitor.load(std::memory_order_relaxed)) {
            char line[384];
            char who[96] = "?";
            diag_caller(__builtin_return_address(0), who, sizeof(who));
            snprintf(line, sizeof(line),
                     "load monitor hit exit=android_dlopen_ext file=%s who=%s\n",
                     filename != nullptr ? filename : "(null)", who);
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        }
        if (is_graphics_load(filename)) {
            char gline[256];
            snprintf(gline, sizeof(gline), "load monitor skip graphics: %s\n",
                     filename != nullptr ? filename : "(null)");
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", gline);
        } else if (filename != nullptr && filename[0] != '\0') {
            if (patch_just_loaded(filename) == JustLoadedResult::kLocked) request_patch_pass();
        }
    }
    return handle;
}

/**
 * __loader_android_dlopen_ext 的 hook：libdl 内部转调的实际入口（比公开版多 caller_addr）。
 * 只在加载监视放行它时才会被打上槽；语义与 hooked_android_dlopen_ext 相同：
 * 真加载 → patch 新库 → 原样返回。
 */
static void* hooked_loader_android_dlopen_ext(
    const char* filename, int flags, const android_dlextinfo* extinfo,
    const void* caller_addr) {
    if (real_loader_android_dlopen_ext == nullptr) {
        real_loader_android_dlopen_ext =
            (orig_loader_android_dlopen_ext_t)dlsym(
                RTLD_DEFAULT, "__loader_android_dlopen_ext");
        if (real_loader_android_dlopen_ext == nullptr) {
            // 极端情况：符号不存在时保持原语义不可用（不吞调用）
            return nullptr;
        }
    }
    void* handle = real_loader_android_dlopen_ext(filename, flags, extinfo, caller_addr);
    if (handle != nullptr) {
        diag_probe_dlinfo(handle, filename);   // v150-步骤0：验证 dlinfo 可用性
        if (g_load_monitor.load(std::memory_order_relaxed)) {
            char line[384];
            char who[96] = "?";
            diag_caller(caller_addr != nullptr ? const_cast<void*>(caller_addr)
                                               : __builtin_return_address(0),
                        who, sizeof(who));
            snprintf(line, sizeof(line),
                     "load monitor hit exit=__loader_android_dlopen_ext file=%s who=%s\n",
                     filename != nullptr ? filename : "(null)", who);
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        }
        if (is_graphics_load(filename)) {
            char gline[256];
            snprintf(gline, sizeof(gline), "load monitor skip graphics: %s\n",
                     filename != nullptr ? filename : "(null)");
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", gline);
        } else if (filename != nullptr && filename[0] != '\0') {
            if (patch_just_loaded(filename) == JustLoadedResult::kLocked) request_patch_pass();
        }
    }
    return handle;
}

// ==================== Diagnostic hooks (log-only) ====================
//
// Identify which environment channel a packer shell actually uses
// before dying: dl_iterate_phdr (library enumeration that bypasses all
// /proc spoofing), ptrace + fork (dual-process anti-debug dance),
// syscall (raw syscalls that bypass the PLT hooks on open/openat), and
// opendir (directory enumeration; its libc-internal openat also
// bypasses our PLT hooks). These hooks NEVER alter behaviour: they log
// (rate limited, caller attributed via dladdr) and forward to the real
// implementation.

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

static orig_dl_iterate_phdr_t real_dl_iterate_phdr = nullptr;
static orig_ptrace_t real_ptrace = nullptr;
static orig_syscall_t real_syscall = nullptr;
static orig_fork_t real_fork = nullptr;
static orig_opendir_t real_opendir = nullptr;
static orig_mkdir_t real_mkdir = nullptr;
static orig_mkdirat_t real_mkdirat = nullptr;
static orig_unlink_t real_unlink = nullptr;
static orig_unlinkat_t real_unlinkat = nullptr;
static orig_rename_t real_rename = nullptr;

typedef void* (*orig_mmap_t)(void*, size_t, int, int, int, off_t);
static orig_mmap_t real_mmap = nullptr;

// v89 (diagnostic only): control witness for mprotect. Same window/guest
// gate shape as hooked_mmap, plus the g_v89_syscall flag gate, so it is
// silent unless the v89 probe is armed. Cap 4096, then one CAP line.
typedef int (*orig_mprotect_t)(void*, size_t, int);
static orig_mprotect_t real_mprotect = nullptr;
static std::atomic<long> g_v89g_mprotect_logged{0};

static void diag_caller(void* ret_addr, char* buf, size_t len) {
    Dl_info info;
    if (ret_addr != nullptr && dladdr(ret_addr, &info) && info.dli_fname != nullptr) {
        const char* base = strrchr(info.dli_fname, '/');
        snprintf(buf, len, "%s", base != nullptr ? base + 1 : info.dli_fname);
    } else {
        snprintf(buf, len, "?");
    }
}

static int hooked_dl_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t, void*),
                                  void* data) {
    static int logged = 0;
    if (logged < 10) {
        logged++;
        char who[128], cb_who[128];
        diag_caller(__builtin_return_address(0), who, sizeof(who));
        diag_caller((void*)callback, cb_who, sizeof(cb_who));
        LOGI("DIAG dl_iterate_phdr called by %s (callback in %s)", who, cb_who);
    }
    if (real_dl_iterate_phdr) return real_dl_iterate_phdr(callback, data);
    return -1;
}

static long hooked_ptrace(int request, ...) {
    va_list ap;
    va_start(ap, request);
    pid_t pid = va_arg(ap, pid_t);
    void* addr = va_arg(ap, void*);
    void* data = va_arg(ap, void*);
    va_end(ap);
    static int logged = 0;
    if (logged < 30) {
        logged++;
        char who[128];
        diag_caller(__builtin_return_address(0), who, sizeof(who));
        LOGI("DIAG ptrace req=%d pid=%d addr=%p data=%p by %s",
             request, (int)pid, addr, data, who);
    }
    if (real_ptrace) return real_ptrace(request, pid, addr, data);
    errno = ENOSYS;
    return -1;
}

// v72: reentrancy guards must never touch TLS/emutls or malloc.
// fix-draft-hooked-syscall-emutls-reentrancy.md (proven at launch44,
// photographed again at launch94 with a 512-frame tombstone): a
// `__thread` flag's first touch on a thread goes through
// __emutls_get_address → malloc; scudo's slow path calls libc
// syscall(), which is GOT-hooked back into hooked_syscall before
// the emutls block exists → unbounded recursion → stack overflow.
// Per-thread state therefore lives in BSS slots indexed by tid.
// (v74 correction: libc gettid() is NOT safe here — its cold-TLS
// slow path calls the hooked `syscall` symbol; the tid is fetched
// through the exempt svc trampoline instead, see nv_tid_acquire.)
// A slot collision (tid & 255 shared with a live thread) only ever
// skips logging, never forwarding.
struct NvTidSlot {
    volatile pid_t tid;
    volatile int depth;
};
// One table per guarded entry point (the two guards were separate
// flags before v72 and stay independent: being inside one must not
// suppress the other's logging).
static NvTidSlot g_tid_slots[256];
[[maybe_unused]] static NvTidSlot g_sc_tid_slots[256];

// Defined further below (exempt svc trampoline: a bare svc whose
// instruction address the seccomp filter lets through). Declared
// here because nv_tid_acquire must use it — see its comment.
extern "C" long nv_seccomp_svc(long nr, long a0, long a1, long a2,
                               long a3);

static NvTidSlot* nv_tid_acquire(NvTidSlot* table) {
    // v74: do NOT call libc gettid() here. On Android 17 bionic,
    // gettid()'s slow path (taken whenever the calling thread's
    // TLS tid cache is cold — e.g. payload code running on a
    // hand-rolled stack/TLS) is `mov w0, #__NR_gettid; bl
    // syscall@plt`, and the syscall symbol is GOT-hooked to
    // hooked_syscall: acquire -> gettid -> syscall -> hooked_syscall
    // -> acquire ... recursed until the stack guard page
    // (launches 95/96: main thread wedged before StartPage,
    // fault x0=0xb2 at hooked_syscall+0x20). The exempt trampoline
    // issues the svc directly: no PLT, no libc, no recursion.
    // (The trampoline exists only on aarch64; the 32-bit build
    // keeps the libc call — the supervisor path is arm64-only.)
#if defined(__aarch64__)
    pid_t t = static_cast<pid_t>(
        nv_seccomp_svc(__NR_gettid, 0, 0, 0, 0));
#else
    pid_t t = gettid();
#endif
    NvTidSlot& s = table[t & 255];
    if (s.tid != t) {
        if (s.tid != 0) return nullptr;  // slot owned by a live tid
        s.tid = t;
    }
    if (s.depth > 0) return nullptr;    // re-entry: skip, no leak
    s.depth = 1;
    return &s;
}
static void nv_tid_release(NvTidSlot* s) {
    if (s) s->depth = 0;
}

static long hooked_syscall(long number, ...) {
    va_list ap;
    va_start(ap, number);
    long a1 = va_arg(ap, long);
    long a2 = va_arg(ap, long);
    long a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long);
    long a6 = va_arg(ap, long);
    va_end(ap);

    NvTidSlot* guard = nv_tid_acquire(g_tid_slots);
    if (guard) {
        // aarch64 numbers of interest: faccessat=48, openat=56, close=57,
        // getdents64=61, read=63, pread64=67, readlinkat=78,
        // newfstatat=79, ptrace=117, kill=129, tgkill=131, clone=220
        bool interesting = number == 48 || number == 56 || number == 57 ||
                           number == 61 || number == 63 || number == 67 ||
                           number == 78 || number == 79 || number == 117 ||
                           number == 129 || number == 131 || number == 220;
        static int logged_int = 0, logged_other = 0;
        if ((interesting && logged_int < 40) || (!interesting && logged_other < 10)) {
            if (interesting) logged_int++; else logged_other++;
            char who[128];
            diag_caller(__builtin_return_address(0), who, sizeof(who));
            if (number == 56 && a2 != 0) {
                LOGI("DIAG syscall openat dirfd=%ld path=%s by %s",
                     a1, (const char*)a2, who);
            } else {
                LOGI("DIAG syscall nr=%ld a1=%ld a2=%ld a3=%ld by %s",
                     number, a1, a2, a3, who);
            }
        }
        nv_tid_release(guard);
    }
    if (real_syscall) return real_syscall(number, a1, a2, a3, a4, a5, a6);
    errno = ENOSYS;
    return -1;
}

static pid_t hooked_fork() {
    static int logged = 0;
    bool log_it = logged < 10;
    if (log_it) {
        logged++;
        char who[128];
        diag_caller(__builtin_return_address(0), who, sizeof(who));
        LOGI("DIAG fork called by %s (in pid %d)", who, (int)getpid());
    }
    pid_t r = real_fork ? real_fork() : -1;
    if (log_it) LOGI("DIAG fork returned %d in pid %d", (int)r, (int)getpid());
    return r;
}

/* ===== 文件系统 hook 观测设施（类型与状态声明在 state.h，N-1 搬出） ===== */
FsOpStats g_fs_mkdir_stats;
FsOpStats g_fs_opendir_stats;
FsOpStats g_fs_unlink_stats;
FsOpStats g_fs_rename_stats;
std::atomic<int> g_fs_logs{0};

nextvm::diag::OverwriteRing<FsRecord, FS_RECENT_CAP> g_fs_recent_ring;
std::mutex g_fs_recent_mu;

static void fs_record(const char* op, const char* from, const char* to, int err) {
    std::lock_guard<std::mutex> guard(g_fs_recent_mu);
    FsRecord& r = g_fs_recent_ring.next(nullptr);
    snprintf(r.op, sizeof(r.op), "%s", op == nullptr ? "?" : op);
    snprintf(r.from, sizeof(r.from), "%s", from == nullptr ? "" : from);
    snprintf(r.to, sizeof(r.to), "%s", to == nullptr ? "" : to);
    r.err = err;
}

static void fs_note(FsOpStats* st, const char* op, const char* from,
                    const char* to, int err) {
    st->total.fetch_add(1);
    bool hit = (to != nullptr);
    if (hit) st->translated.fetch_add(1);
    if (err != 0) st->fail.fetch_add(1);
    if (hit || err != 0) fs_record(op, from, to, err);
    int n = ++g_fs_logs;
    if (n <= 24) {
        if (hit) LOGD("%s: %s -> %s%s", op, from, to, err ? " (fail)" : "");
        else if (err) LOGD("%s: %s (fail errno=%d)", op, from, err);
    }
}

static DIR* hooked_opendir(const char* path) {
    if (path != nullptr && strstr(path, "/proc") != nullptr) {
        static int logged = 0;
        if (logged < 20) {
            logged++;
            char who[128];
            diag_caller(__builtin_return_address(0), who, sizeof(who));
            LOGI("DIAG opendir %s by %s", path, who);
        }
    }
    if (real_opendir == nullptr) return nullptr;
    // 目录列举也必须走重定向：否则应用列的是宿主目录，而文件写在沙箱
    std::string redirected = redirect_path(path);
    if (!redirected.empty()) {
        DIR* d = real_opendir(redirected.c_str());
        fs_note(&g_fs_opendir_stats, "opendir", path, redirected.c_str(),
                d == nullptr ? errno : 0);
        ns_trace_libc_call("opendir", -1, path, 0, d == nullptr ? -1 : 0,
                            d == nullptr ? errno : 0, __builtin_return_address(0));
        return d;
    }
    DIR* d0 = real_opendir(path);
    if (d0 == nullptr) fs_note(&g_fs_opendir_stats, "opendir", path, nullptr, errno);
    else g_fs_opendir_stats.total.fetch_add(1);
    ns_trace_libc_call("opendir", -1, path, 0, d0 == nullptr ? -1 : 0,
                        d0 == nullptr ? errno : 0, __builtin_return_address(0));
    return d0;
}

/* mkdir/mkdirat: 只建最后一级（AOSP 语义），父目录缺失时返回 -1/ENOENT。 */
static int hooked_mkdir(const char* path, mode_t mode) {
    if (real_mkdir == nullptr) { errno = ENOSYS; return -1; }
    std::string redirected = redirect_path(path);
    if (!redirected.empty()) {
        int r = real_mkdir(redirected.c_str(), mode);
        fs_note(&g_fs_mkdir_stats, "mkdir", path, redirected.c_str(),
                r == 0 ? 0 : errno);
        return r;
    }
    int r0 = real_mkdir(path, mode);
    if (r0 == 0) g_fs_mkdir_stats.total.fetch_add(1);
    else fs_note(&g_fs_mkdir_stats, "mkdir", path, nullptr, errno);
    return r0;
}

static int hooked_mkdirat(int dirfd, const char* path, mode_t mode) {
    if (real_mkdirat == nullptr) { errno = ENOSYS; return -1; }
    if (path != nullptr && path[0] == '/') {
        std::string redirected = redirect_path(path);
        if (!redirected.empty()) {
            LOGD("mkdirat(abs): %s -> %s", path, redirected.c_str());
            return real_mkdirat(dirfd, redirected.c_str(), mode);
        }
    }
    return real_mkdirat(dirfd, path, mode);
}

/* unlink/unlinkat: 安全红线 —— 不重定向会删到宿主真实文件。 */
static int hooked_unlink(const char* path) {
    if (real_unlink == nullptr) { errno = ENOSYS; return -1; }
    std::string redirected = redirect_path(path);
    if (!redirected.empty()) {
        int r = real_unlink(redirected.c_str());
        fs_note(&g_fs_unlink_stats, "unlink", path, redirected.c_str(),
                r == 0 ? 0 : errno);
        return r;
    }
    int r0 = real_unlink(path);
    if (r0 == 0) g_fs_unlink_stats.total.fetch_add(1);
    else fs_note(&g_fs_unlink_stats, "unlink", path, nullptr, errno);
    return r0;
}

static int hooked_unlinkat(int dirfd, const char* path, int flags) {
    if (real_unlinkat == nullptr) { errno = ENOSYS; return -1; }
    if (path != nullptr && path[0] == '/') {
        std::string redirected = redirect_path(path);
        if (!redirected.empty()) {
            LOGD("unlinkat(abs): %s -> %s", path, redirected.c_str());
            return real_unlinkat(dirfd, redirected.c_str(), flags);
        }
    }
    return real_unlinkat(dirfd, path, flags);
}

/* rename: 源/目标各自翻译（保存网页的「临时 -> 正式」这一步）。 */
static int hooked_rename(const char* oldpath, const char* newpath) {
    if (real_rename == nullptr) { errno = ENOSYS; return -1; }
    if (ns_observe_only(__builtin_return_address(0))) {
        return real_rename(oldpath, newpath);
    }
    std::string srcR = redirect_path(oldpath);
    std::string dstR = redirect_path(newpath);
    const char* src = srcR.empty() ? oldpath : srcR.c_str();
    const char* dst = dstR.empty() ? newpath : dstR.c_str();
    int r = real_rename(src, dst);
    bool hit = !srcR.empty() || !dstR.empty();
    fs_note(&g_fs_rename_stats, "rename", oldpath, hit ? dst : nullptr,
            r == 0 ? 0 : errno);
    return r;
}

/**
 * v87 (diagnostic only): hooked mmap() — record-only Tier 1 probe.
 * Records only calls passing ALL filters: loader window open, CM guest
 * (or sc-mmap-probe flag for the Unicom noise run), anonymous
 * (fd == -1, MAP_ANONYMOUS), PROT_EXEC, length in dexvmp magnitude
 * [512KB, 1MB]. Otherwise forwards silently. Cap 512 records.
 * Forbidden zone: body uses only integer compares, the package string
 * compare, an atomic counter, LOGI and real_mmap — no libc call that
 * could route through a patched PLT entry.
 */
static void* hooked_mmap(void* addr, size_t length, int prot, int flags,
                         int fd, off_t offset) {
    if (g_v87_window_open.load(std::memory_order_relaxed) &&
        (g_v87_probe_all ||
         g_spoofed_package_name ==
             "com.greenpoint.android.mc10086.activity") &&
        fd == -1 && (flags & MAP_ANONYMOUS) != 0 &&
        (prot & PROT_EXEC) != 0 &&
        length >= (size_t)(512 << 10) && length <= (size_t)(1024 << 10)) {
        int n = g_v87_mmap_logged.fetch_add(1, std::memory_order_relaxed);
        if (n < 512) {
            LOGI("V87 MMAP addr=%p len=%zu prot=0x%x flags=0x%x fd=%d",
                 addr, length, prot, flags, fd);
        }
    }
    if (real_mmap) return real_mmap(addr, length, prot, flags, fd, offset);
    return nullptr;
}

/**
 * v89 (diagnostic only): GOT mprotect control witness. Records every
 * mprotect in the v89 window (no prot filter here — the BPF pre-filter
 * lives only on the seccomp path). The SecNeo stub's PLT mprotect calls
 * are visible only because the stub exception below patches mprotect
 * alongside mmap; raw-svc mprotect from any module is invisible here
 * and is the seccomp witness's job. Forbidden zone mirrors hooked_mmap:
 * integer compares, one atomic counter, LOGI, real_mprotect only.
 */
static int hooked_mprotect(void* addr, size_t length, int prot) {
    if (g_v89_syscall &&
        g_v89_window_open.load(std::memory_order_relaxed) &&
        (g_v87_probe_all ||
         g_spoofed_package_name ==
             "com.greenpoint.android.mc10086.activity")) {
        long n = g_v89g_mprotect_logged.fetch_add(1, std::memory_order_relaxed);
        if (n < 4096) {
            LOGI("V89G MPROTECT addr=%p len=%zu prot=0x%x", addr, length, prot);
        } else if (n == 4096) {
            LOGI("V89G CAP");
        }
    }
    if (real_mprotect) return real_mprotect(addr, length, prot);
    return -1;
}

// ==================== GOT/PLT Hook Installation ====================

/**
 * Check if a memory address is safely readable using mincore() as a fast check,
 * falling back to a SIGSEGV-safe read probe.
 */
static bool is_address_readable(const void* addr, size_t len) {
    if (addr == nullptr) return false;
    uintptr_t uaddr = reinterpret_cast<uintptr_t>(addr);
    // Reject addresses in the first 64KB (likely relative offsets, not real pointers)
    if (uaddr < 0x10000) return false;

    // Try writing to /proc/self/mem trick — but simplest: use msync as a probe
    size_t page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    uintptr_t page_start = uaddr & ~(page_size - 1);
    // msync on a non-mapped page returns -1 with ENOMEM
    if (msync(reinterpret_cast<void*>(page_start), page_size, MS_ASYNC) != 0) {
        return false;
    }
    // Also check the end of the range
    uintptr_t end_page = (uaddr + len - 1) & ~(page_size - 1);
    if (end_page != page_start) {
        if (msync(reinterpret_cast<void*>(end_page), page_size, MS_ASYNC) != 0) {
            return false;
        }
    }
    return true;
}

// ==================== v148: failed-connect / failed-DNS ring ====================
// v148 change vs v147: connect events with errno == EINPROGRESS are no
// longer recorded (non-blocking "in progress", not a failure). Only hard
// connect errors and getaddrinfo failures reach the ring.
// Diagnostic only, CM-gated. Hook bodies obey the forbidden-zone rule:
// integer compares, one package-string compare, fixed-buffer copies and
// atomic slot claims only — no PLT-routed libc calls, no allocation,
// no file I/O (a hook body that opened a file would recurse through
// hooked_open/hooked_fopen). Events are drained to v148-connect-probe.log
// by Kotlin (face-tap delayed dump + 20s timer), never from a hook.
// Recorded data is infrastructure only: endpoint IP/port, errno/EAI code,
// wall-clock ms. No hostnames beyond the DNS query name, no URLs, no
// request or response content.
// v148 事件类型与环形缓冲的声明在 state.h（N-1 搬出）
nextvm::diag::DropNewRing<V148Event, kV148Cap> g_v148_ring;

static int64_t v148_wall_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int hooked_connect(int sockfd, const struct sockaddr* addr,
                          socklen_t addrlen) {
    if (real_connect == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    int rc = real_connect(sockfd, addr, addrlen);
    if (rc < 0 && addr != nullptr &&
        g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity") {
        // Internet sockets only; AF_UNIX noise is skipped.
        if (addr->sa_family == AF_INET || addr->sa_family == AF_INET6) {
            int e = errno;
            // v148: EINPROGRESS is NOT a failure. It is the normal
            // "in progress" return of a non-blocking connect — Android
            // timed Socket.connect takes this path for every attempt,
            // then resolves the outcome via poll + SO_ERROR. v147
            // recorded it and drowned real errors in noise. Pending
            // connects are skipped without consuming a ring slot;
            // only hard errors (refused, timeout, unreachable,
            // reset, ...) are recorded.
            if (e == EINPROGRESS) {
                return rc;
            }
            int slot = g_v148_ring.reserve();
            if (slot >= 0) {
                V148Event& ev = g_v148_ring.slot(slot);
                ev.wall_ms = v148_wall_ms();
                ev.kind = 0;
                ev.err = e;
                ev.port = 0;
                ev.ip[0] = '\0';
                ev.host[0] = '\0';
                if (addr->sa_family == AF_INET &&
                    addrlen >= static_cast<socklen_t>(sizeof(struct sockaddr_in))) {
                    const struct sockaddr_in* in =
                        reinterpret_cast<const struct sockaddr_in*>(addr);
                    ev.port = ntohs(in->sin_port);
                    inet_ntop(AF_INET, &in->sin_addr, ev.ip, sizeof(ev.ip));
                } else if (addr->sa_family == AF_INET6 &&
                           addrlen >= static_cast<socklen_t>(sizeof(struct sockaddr_in6))) {
                    const struct sockaddr_in6* in6 =
                        reinterpret_cast<const struct sockaddr_in6*>(addr);
                    ev.port = ntohs(in6->sin6_port);
                    inet_ntop(AF_INET6, &in6->sin6_addr, ev.ip,
                              sizeof(ev.ip));
                }
                g_v148_ring.publish(slot);
            }
        }
    }
    return rc;
}

static int hooked_getaddrinfo(const char* node, const char* service,
                              const struct addrinfo* hints,
                              struct addrinfo** res) {
    if (real_getaddrinfo == nullptr) {
        return EAI_SYSTEM;
    }
    int rc = real_getaddrinfo(node, service, hints, res);
    if (rc != 0 &&
        g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity") {
        int slot = g_v148_ring.reserve();
        if (slot >= 0) {
            V148Event& ev = g_v148_ring.slot(slot);
            ev.wall_ms = v148_wall_ms();
            ev.kind = 1;
            ev.err = rc;
            ev.port = 0;
            ev.ip[0] = '\0';
            if (node != nullptr) {
                strncpy(ev.host, node, sizeof(ev.host) - 1);
                ev.host[sizeof(ev.host) - 1] = '\0';
            } else {
                strncpy(ev.host, "(null)", sizeof(ev.host) - 1);
                ev.host[sizeof(ev.host) - 1] = '\0';
            }
            g_v148_ring.publish(slot);
        }
    }
    return rc;
}

/**
 * Hook entry: maps a symbol name to our hook function and the saved original pointer.
 */
struct HookEntry {
    const char* symbol;
    void* hook_func;
    void** original_func;
};

static HookEntry g_hook_entries[] = {
    {"open",                    (void*)hooked_open,                 (void**)&real_open},
    {"openat",                  (void*)hooked_openat,               (void**)&real_openat},
    {"access",                  (void*)hooked_access,               (void**)&real_access},
    {"stat",                    (void*)hooked_stat,                 (void**)&real_stat},
    {"lstat",                   (void*)hooked_lstat,                (void**)&real_lstat},
    {"readlink",                (void*)hooked_readlink,             (void**)&real_readlink},
    {"fopen",                   (void*)hooked_fopen,                (void**)&real_fopen},
    {"__system_property_get",   (void*)hooked_system_property_get,  (void**)&real_system_property_get},
    {"open64",                  (void*)hooked_open,                 (void**)&real_open},
    {"openat64",                (void*)hooked_openat,               (void**)&real_openat},
    {"fopen64",                 (void*)hooked_fopen,                (void**)&real_fopen},
    {"dlopen",                  (void*)hooked_dlopen,               (void**)&real_dlopen},
    {"android_dlopen_ext",      (void*)hooked_android_dlopen_ext,   (void**)&real_android_dlopen_ext},
    {"__loader_android_dlopen_ext", (void*)hooked_loader_android_dlopen_ext,
                                    (void**)&real_loader_android_dlopen_ext},
    {"dl_iterate_phdr",         (void*)hooked_dl_iterate_phdr,      (void**)&real_dl_iterate_phdr},
    {"ptrace",                  (void*)hooked_ptrace,               (void**)&real_ptrace},
    {"syscall",                 (void*)hooked_syscall,              (void**)&real_syscall},
    {"fork",                    (void*)hooked_fork,                 (void**)&real_fork},
    {"opendir",                 (void*)hooked_opendir,              (void**)&real_opendir},
    {"mkdir",                   (void*)hooked_mkdir,                (void**)&real_mkdir},
    {"mkdirat",                 (void*)hooked_mkdirat,              (void**)&real_mkdirat},
    {"unlink",                  (void*)hooked_unlink,               (void**)&real_unlink},
    {"unlinkat",                (void*)hooked_unlinkat,             (void**)&real_unlinkat},
    {"rename",                  (void*)hooked_rename,               (void**)&real_rename},
    {"mmap",                    (void*)hooked_mmap,                 (void**)&real_mmap},
    {"mprotect",                (void*)hooked_mprotect,             (void**)&real_mprotect},
    {"connect",                 (void*)hooked_connect,              (void**)&real_connect},
    {"getaddrinfo",             (void*)hooked_getaddrinfo,          (void**)&real_getaddrinfo},
};
static constexpr int g_hook_count = sizeof(g_hook_entries) / sizeof(g_hook_entries[0]);

/**
 * Replace a single GOT entry.
 * Makes the GOT page writable, swaps the pointer, restores permissions.
 *
 * @param got_addr  Pointer to the GOT entry to patch
 * @param new_func  The hook function to install
 * @param old_func  Output: the original function pointer that was in the GOT
 * @return true on success
 */
static bool patch_got_entry(void** got_addr, void* new_func, void** old_func) {
    if (got_addr == nullptr) return false;
    // Validate the GOT address is in readable memory before dereferencing
    if (!is_address_readable(got_addr, sizeof(void*))) {
        LOGW("GOT addr %p not readable, skipping", got_addr);
        return false;
    }
    if (*got_addr == nullptr) return false;

    // Don't patch if already pointing to our hook
    if (*got_addr == new_func) return true;

    // Save the original
    if (old_func && *old_func == nullptr) {
        *old_func = *got_addr;
    }

    // Calculate page-aligned address
    size_t page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    uintptr_t page_start = reinterpret_cast<uintptr_t>(got_addr) & ~(page_size - 1);

    // Make page writable
    if (mprotect(reinterpret_cast<void*>(page_start), page_size,
                 PROT_READ | PROT_WRITE) != 0) {
        LOGE("mprotect RW failed for GOT entry at %p: %s",
             got_addr, strerror(errno));
        return false;
    }

    // Patch the GOT entry
    *got_addr = new_func;
    // ARM 弱内存模型：写完 GOT 后必须让其它核可见（否则可能长时间读到旧函数指针）。
    __sync_synchronize();
    g_native_stats.slots_patched.fetch_add(1, std::memory_order_relaxed);

    // Restore page permissions (read-only)
    mprotect(reinterpret_cast<void*>(page_start), page_size, PROT_READ);

    return true;
}

// ==================== R2-6b：RELA 遍历的回调（策略层）====================
// 纯遍历在 core/got_patch::for_each_reloc；这里只做"该不该 patch / 怎么写槽"。
constexpr int kAppliedSymsCap = 192;

struct GotPatchCtx {
    const char* lib_name = nullptr;
    const char* only_symbol = nullptr;
    int applied_here = 0;
    int applied_jmprel = 0;
    int applied_rela_dyn = 0;
    char* applied_syms = nullptr;
    int applied_syms_n = 0;
    int matched_hook = -1;
};

static bool got_readable(const void* addr, std::size_t len, void* /*ctx*/) {
    return is_address_readable(addr, len);
}

static bool got_want_sym(const char* sym_name, std::size_t /*sym_index*/, void* vctx) {
    GotPatchCtx* c = static_cast<GotPatchCtx*>(vctx);
    // v87: single-symbol pass (CM libDexHelper.so mmap-only)
    if (c->only_symbol != nullptr && strcmp(sym_name, c->only_symbol) != 0) return false;
    // 加载监视：libart/libdl 的"加载入口"这 1 个符号始终放行，
    // 否则 hooked_android_dlopen_ext 永远接不到 System.loadLibrary 的加载完成事件。
    const bool load_monitor =
        g_load_monitor.load(std::memory_order_relaxed) &&
        nextvm::libfilter::classify_load_monitor(c->lib_name, sym_name).allowed;
    if (load_monitor) {
        char mline[320];
        snprintf(mline, sizeof(mline), "load monitor allow lib=%s sym=%s\n",
                 c->lib_name != nullptr ? c->lib_name : "(null)", sym_name);
        ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", mline);
    }
    // 受限模式（诊断全量 / G3 白名单）：只 patch 允许的符号
    if (!load_monitor && (ns_open_diag_enabled() || ns_lib_allow_hit(c->lib_name)) &&
        !ns_allow_symbol(sym_name)) {
        return false;
    }
    // 深挖：libjavacore 的 PLT 里到底有哪些 I/O 符号，哪些没被我们 hook
    if (c->lib_name != nullptr && strstr(c->lib_name, "libjavacore") != nullptr) {
        static const char* const kIoSyms[] = {
            "open", "openat", "open64", "openat64", "__open_2", "__openat_2",
            "fopen", "fopen64", "stat", "stat64", "lstat", "statx",
            "access", "faccessat", "readlink", "readlinkat",
            "mkdir", "unlink", "rename", "opendir"};
        for (const char* io : kIoSyms) {
            if (strcmp(sym_name, io) != 0) continue;
            bool hookHas = false;
            for (int h = 0; h < g_hook_count; h++) {
                if (strcmp(sym_name, g_hook_entries[h].symbol) == 0) {
                    hookHas = true;
                    break;
                }
            }
            if (hookHas) {
                javacore_hooked_syms().insert(sym_name);
            } else {
                javacore_unhooked_syms().insert(sym_name);
            }
            break;
        }
    }
    for (int h = 0; h < g_hook_count; h++) {
        if (strcmp(sym_name, g_hook_entries[h].symbol) == 0) {
            c->matched_hook = h;
            return true;
        }
    }
    return false;
}

static void got_on_hit(const nextvm::gotpatch::RelocHit& hit, void* vctx) {
    GotPatchCtx* c = static_cast<GotPatchCtx*>(vctx);
    if (c->matched_hook < 0 || c->matched_hook >= g_hook_count) return;
    const HookEntry& e = g_hook_entries[c->matched_hook];
    void** got_addr = reinterpret_cast<void**>(hit.got_addr);
    if (!patch_got_entry(got_addr, e.hook_func, e.original_func)) return;
    ++c->applied_here;
    if (hit.table == 0) {
        ++c->applied_jmprel;
    } else {
        ++c->applied_rela_dyn;
    }
    if (c->applied_syms_n < 12) {
        const std::size_t used = strlen(c->applied_syms);
        if (c->applied_syms_n > 0 && used + 1 < (std::size_t)kAppliedSymsCap) {
            strncat(c->applied_syms, ",", (std::size_t)kAppliedSymsCap - used - 1);
        }
        const std::size_t used2 = strlen(c->applied_syms);
        strncat(c->applied_syms, e.symbol, (std::size_t)kAppliedSymsCap - used2 - 1);
        ++c->applied_syms_n;
    }
    LOGD("Hooked %s in %s (%s)", e.symbol, c->lib_name,
         hit.table == 0 ? "RELA" : "RELA.DYN");
}

/**
 * Process a single loaded shared object: find its GOT and patch entries.
 *
 * Parses the ELF dynamic section to locate .rel.plt / .rela.plt relocations,
 * then patches GOT entries for our target symbols.
 */
static bool patch_library_got(uintptr_t base_addr, const char* lib_name,
                                const ElfW(Dyn)* dynamic,
                                const char* only_symbol = nullptr) {
    if (dynamic == nullptr) return false;
    int applied_here = 0;  // 本库成功替换的 GOT 槽数（N2-C 观测用）
    // 诊断：本库实际打上的符号名（最多 12 个，超出截断）。用于回答
    // "trace 里看不到某次 open，是 hook 没打上还是被过滤掉了"。
    char applied_syms[kAppliedSymsCap] = {0};
    int applied_syms_n = 0;
    // 诊断分项：.rela.plt 与 .rela.dyn 各打了多少槽
    int applied_jmprel = 0;
    int applied_rela_dyn = 0;

    // 解析 PT_DYNAMIC + 指针归一化/窗口校验：纯逻辑在 core/got_patch（R2-6 搬出）。
    // 原来这里有两份等价实现（ns_fix_dyn_ptr 与 rebase_ptr lambda），已合并为一份。
    if (base_addr == 0) {
        LOGW("Skipping %s: base_addr=0, cannot rebase dynamic pointers", lib_name);
        return false;
    }
    const nextvm::gotpatch::DynLayout layout =
        nextvm::gotpatch::parse_dynamic(base_addr, dynamic);
    const ElfW(Sym)* symtab = layout.symtab;
    const char* strtab = layout.strtab;
    const ElfW(Rel)* rel_plt =
        reinterpret_cast<const ElfW(Rel)*>(const_cast<ElfW(Rela)*>(layout.rela_plt));
    const ElfW(Rela)* rela_plt = layout.rela_plt;
    const size_t rel_plt_size = layout.rela_plt_size;
    const size_t rela_plt_size = layout.rela_plt_size;
    const bool use_rela = layout.use_rela;
    // .rela.dyn：全局函数指针形式的外部调用（R_AARCH64_GLOB_DAT）落在这里，
    // 不在 .rela.plt。只遍历 JMPREL 会漏掉这类调用。
    const ElfW(Rela)* rela_dyn = layout.rela_dyn;
    const size_t rela_dyn_size = layout.rela_dyn_size;

    if (layout.unrelocated > 0) {
        char uline[288];
        snprintf(uline, sizeof(uline),
                 "patch skip: unrelocated lib=%s base=%p n=%d\n",
                 lib_name != nullptr ? lib_name : "(null)",
                 reinterpret_cast<void*>(base_addr), layout.unrelocated);
        ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", uline);
    }

    // ============ Hook 作用域过滤（sandboxsensor）============
    // 判据已抽到 core/lib_filter.cpp（N2-A）：四级优先级与关键词逐字照搬，
    // 本处只负责**日志文本**与早退；计数与 patch 动作不变。
    //   1) 容器自身（宿主 APK 的 lib 目录、libnextvm-native.so）  -> 永不 patch
    //   2) 图形栈（Adreno EGL/GLES/Vulkan 驱动、libllvm-glnext）  -> 永不 patch
    //   3) 应用/沙箱库（/data/app、/data/user、/virtual）          -> patch
    //   4) 其他系统库（/system、/apex、/vendor 的非图形库）        -> 由宏控制
#ifndef NS_HOOK_SYSTEM_LIBS
#define NS_HOOK_SYSTEM_LIBS 0
#endif

    if (lib_name != nullptr) {
        const nextvm::libfilter::Verdict verdict =
            nextvm::libfilter::classify_lib(lib_name, NS_HOOK_SYSTEM_LIBS != 0);
        switch (verdict.reason) {
            case nextvm::libfilter::Reason::kContainerSelf:
                g_native_stats.libs_skipped_self_host.fetch_add(
                    1, std::memory_order_relaxed);
                LOGI("GOT patch skipped (container self): %s", lib_name);
                break;
            case nextvm::libfilter::Reason::kGraphicsStack:
                g_native_stats.libs_skipped_graphics.fetch_add(
                    1, std::memory_order_relaxed);
                LOGI("GOT patch skipped (graphics stack): %s", lib_name);
                break;
            case nextvm::libfilter::Reason::kSystemLib:
                if (verdict.decision == nextvm::libfilter::Decision::kSkip) {
                    g_native_stats.libs_skipped_syslib.fetch_add(
                        1, std::memory_order_relaxed);
                    LOGI("GOT patch skipped (system lib, NS_HOOK_SYSTEM_LIBS=0): %s",
                         lib_name);
                }
                break;
            default:
                break;
        }
        if (verdict.decision == nextvm::libfilter::Decision::kSkip) {
            // 加载监视的库必须继续走到符号循环（否则监视永远不生效）：
            // 图形栈/容器自身仍一律跳过（历史事故：patch 图形栈导致 SIGABRT）。
            if (!nextvm::libfilter::should_process_lib(
                    lib_name, verdict.decision, verdict.reason,
                    g_load_monitor.load(std::memory_order_relaxed),
                    ns_open_diag_enabled(), ns_lib_allow_hit(lib_name))) {
                return false;
            }
        }
    }

    if (symtab == nullptr || strtab == nullptr) return false;
    // 只有 .rela.dyn 的库（无 PLT 表）也必须处理。
    if (rel_plt == nullptr && rela_plt == nullptr && rela_dyn == nullptr) return false;

    // Verify symtab and strtab are actually readable memory
    if (!is_address_readable(symtab, sizeof(ElfW(Sym))) ||
        !is_address_readable(strtab, 1)) {
        LOGW("Skipping %s: symtab(%p) or strtab(%p) not in readable memory",
             lib_name, symtab, strtab);
        return false;
    }

    // Also validate relocation table pointer
    if (use_rela && rela_plt) {
        if (!is_address_readable(rela_plt, sizeof(ElfW(Rela)))) {
            LOGW("Skipping %s: rela_plt(%p) not readable", lib_name, rela_plt);
            return false;
        }
    } else if (rel_plt) {
        if (!is_address_readable(rel_plt, sizeof(ElfW(Rel)))) {
            LOGW("Skipping %s: rel_plt(%p) not readable", lib_name, rel_plt);
            return false;
        }
    }

    // 两张重定位表共用同一套打槽逻辑（R2-6b：遍历已下沉到 core/got_patch）：
    //   .rela.plt（DT_JMPREL，JUMP_SLOT）—— PLT 跳转
    //   .rela.dyn（DT_RELA，GLOB_DAT）  —— 全局函数指针形式的外部调用
#if defined(__aarch64__)
    const bool is_aarch64 = true;
#else
    const bool is_aarch64 = false;
#endif
    if (use_rela) {
        GotPatchCtx gctx;
        gctx.lib_name = lib_name;
        gctx.only_symbol = only_symbol;
        gctx.applied_syms = applied_syms;
        nextvm::gotpatch::for_each_reloc(layout, base_addr, is_aarch64, got_readable,
                                         got_want_sym, got_on_hit, &gctx);
        applied_here = gctx.applied_here;
        applied_jmprel = gctx.applied_jmprel;
        applied_rela_dyn = gctx.applied_rela_dyn;
        applied_syms_n = gctx.applied_syms_n;
    }

    if (!use_rela && rel_plt != nullptr && rel_plt_size > 0) {
        // Process REL entries (arm32, x86)
        size_t count = rel_plt_size / sizeof(ElfW(Rel));
        for (size_t i = 0; i < count; i++) {
            const ElfW(Rel)& entry = rel_plt[i];
            size_t sym_idx = ELF_R_SYM(entry.r_info);
            if (sym_idx == 0) continue;

            // Validate sym_idx access is safe
            const ElfW(Sym)* sym_entry_ptr = &symtab[sym_idx];
            if (!is_address_readable(sym_entry_ptr, sizeof(ElfW(Sym)))) continue;

            uint32_t st_name = symtab[sym_idx].st_name;
            const char* sym_name = strtab + st_name;
            if (!is_address_readable(sym_name, 1)) continue;
            if (sym_name[0] == '\0') continue;
            // v87: single-symbol pass (CM libDexHelper.so mmap-only)
            if (only_symbol != nullptr && strcmp(sym_name, only_symbol) != 0)
                continue;
            // 受限模式（诊断全量 / G3 白名单）：只 patch 允许的符号
            if ((ns_open_diag_enabled() || ns_lib_allow_hit(lib_name)) &&
                !ns_allow_symbol(sym_name))
                continue;

            for (int h = 0; h < g_hook_count; h++) {
                if (strcmp(sym_name, g_hook_entries[h].symbol) == 0) {
                    void** got_addr = reinterpret_cast<void**>(
                        base_addr + entry.r_offset);
                    if (patch_got_entry(got_addr, g_hook_entries[h].hook_func,
                                       g_hook_entries[h].original_func)) {
                        ++applied_here;
                        if (applied_syms_n < 12) {
                            if (applied_syms_n > 0) {
                                strncat(applied_syms, ",",
                                        sizeof(applied_syms) - strlen(applied_syms) - 1);
                            }
                            strncat(applied_syms, sym_name,
                                    sizeof(applied_syms) - strlen(applied_syms) - 1);
                            ++applied_syms_n;
                        }
                        LOGD("Hooked %s in %s (REL)", sym_name, lib_name);
                    }
                    break;
                }
            }
        }
    }

    if (applied_here > 0) {
        g_native_stats.libs_applied.fetch_add(1, std::memory_order_relaxed);
        // 诊断：把"这个库实际打上了哪些符号"落盘。
        // 只对 app/沙箱库写（量小），避免 1000+ 系统库把文件刷爆。
        if (lib_name != nullptr && (std::strstr(lib_name, "/data/") != nullptr ||
                                    std::strstr(lib_name, "virtual") != nullptr)) {
            char line[384];
            snprintf(line, sizeof(line),
                     "patch syms: applied=%d jmprel=%d rela_dyn=%d lib=%s syms=[%s]\n",
                     applied_here, applied_jmprel, applied_rela_dyn, lib_name, applied_syms);
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        }
    }
    javacore_dump_io_syms(lib_name);
    return applied_here > 0;
}

// Base addresses already processed by a patch pass. Libraries loaded
// after nativeInit are patched by re-running the pass from the dlopen
// hooks; this set keeps the pass idempotent and cheap.
static std::unordered_set<uintptr_t> g_patched_bases;
static std::mutex g_patch_mutex;

// v90 (diagnostic only, launch116): INIT 后 BSS 读取，见
// nvdbg2/launch116/probe-design-v90-bss.md。FNV-1a 64 位指纹：
// 只记 keybuf 指纹，不记原始 key 字节。
static unsigned long long v90b_fnv1a64(const unsigned char* data,
                                        size_t len) {
    unsigned long long h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

// v90: 读一个壳库 INIT 后的 BSS 槽位并记一行 V90B BSS。
// 只读不写；读前先过 is_address_readable（patch_got_entry 同款），
// 不可读只记 SKIP，不解引用。每库上限 8 条 + 一行 CAP。
// 槽位（Tier 0 已核，两库布局一致）：
//   DexHelper: BSS 页 = base + 0x15000；dexjni: base + 0x13000。
//   +0x40 = pread#2 offset, +0x50 = keybuf#1（20 字节）,
//   +0x7c = pread#1 offset, +0x80 = key 派生值（只记布尔）。
static void v90b_read_bss(const char* name, uintptr_t base) {
    if (base == 0) return;
    const bool is_helper = strstr(name, "libDexHelper.so") != nullptr;
    const uintptr_t bss = base + (is_helper ? 0x15000 : 0x13000);
    const char* lib = is_helper ? "DexHelper" : "dexjni";
    static std::atomic<int> s_helper_count{0};
    static std::atomic<int> s_dexjni_count{0};
    static std::atomic<bool> s_helper_capped{false};
    static std::atomic<bool> s_dexjni_capped{false};
    std::atomic<int>& count = is_helper ? s_helper_count : s_dexjni_count;
    std::atomic<bool>& capped = is_helper ? s_helper_capped : s_dexjni_capped;
    const int seq = count.fetch_add(1, std::memory_order_relaxed);
    if (seq >= 8) {
        if (!capped.exchange(true, std::memory_order_relaxed)) {
            LOGI("V90B BSS CAP lib=%s", lib);
        }
        return;
    }
    const uintptr_t keybuf = bss + 0x50;
    if (!is_address_readable(reinterpret_cast<const void*>(keybuf), 20)) {
        LOGI("V90B BSS SKIP lib=%s seq=%d base=%p unreadable", lib, seq,
             reinterpret_cast<void*>(base));
        return;
    }
    unsigned int off40 = 0, off7c = 0, slot80 = 0;
    bool off_ok = true;
    if (is_address_readable(reinterpret_cast<const void*>(bss + 0x40), 4)) {
        off40 = *reinterpret_cast<const volatile unsigned int*>(bss + 0x40);
    } else {
        off_ok = false;
    }
    if (is_address_readable(reinterpret_cast<const void*>(bss + 0x7c), 4)) {
        off7c = *reinterpret_cast<const volatile unsigned int*>(bss + 0x7c);
    } else {
        off_ok = false;
    }
    if (is_address_readable(reinterpret_cast<const void*>(bss + 0x80), 4)) {
        slot80 = *reinterpret_cast<const volatile unsigned int*>(bss + 0x80);
    } else {
        off_ok = false;
    }
    const unsigned char* kb =
        reinterpret_cast<const unsigned char*>(keybuf);
    bool all_zero = true;
    for (int i = 0; i < 20; i++) {
        if (kb[i] != 0) {
            all_zero = false;
            break;
        }
    }
    const unsigned long long fp = v90b_fnv1a64(kb, 20);
    LOGI("V90B BSS lib=%s seq=%d base=%p keybuf_zero=%d keybuf_fp=%llx "
         "off40=%x off7c=%x slot80_zero=%d off_ok=%d",
         lib, seq, reinterpret_cast<void*>(base), all_zero ? 1 : 0, fp,
         off40, off7c, slot80 == 0 ? 1 : 0, off_ok ? 1 : 0);
}

/**
 * dl_iterate_phdr callback — called for each loaded shared object.
 * We find the PT_DYNAMIC segment and use it to locate GOT entries.
 */
static int install_hooks_callback(struct dl_phdr_info* info, size_t /*size*/, void* /*data*/) {
    if (info->dlpi_name == nullptr) return 0;
    g_native_stats.libs_scanned.fetch_add(1, std::memory_order_relaxed);

    // v90: INIT 后 BSS 读取。位置注意：必须放在 g_patched_bases
    // early-return 之前——窗口块在 early-return 之后、只跑首见，
    // 而 BSS 读要每 pass 都跑（时间线），故放此处。CM 门控用
    // g_spoofed_package_name（回调里 v57 块的同款门控；第二匿名
    // 命名空间的 g_sc_guest_pkg 在此位置不可见）。
    if (g_v90_bss_probe &&
        g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity" &&
        (strstr(info->dlpi_name, "libDexHelper.so") != nullptr ||
         strstr(info->dlpi_name, "libdexjni.so") != nullptr)) {
        v90b_read_bss(info->dlpi_name, info->dlpi_addr);
    }

    // Already processed by an earlier pass — nothing to do.
    if (info->dlpi_addr != 0 && g_patched_bases.count(info->dlpi_addr)) return 0;

    const char* name = info->dlpi_name;

    // Skip empty names (main executable) and our own library
    if (name[0] == '\0') return 0;
    if (strstr(name, "libnextvm") != nullptr) {
        g_native_stats.libs_skipped_self.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    // v87: open the mmap-probe window when a shell loader lib first
    // appears in the link map. Set before every early return below so
    // even the v57-exempt CM libDexHelper.so opens the window.
    if (strstr(name, "libDexHelper.so") != nullptr ||
        strstr(name, "libdexjni.so") != nullptr) {
        g_v87_window_open.store(true, std::memory_order_relaxed);
    }

    // v89: own window flag, same position (before every early return).
    // CM path mirrors v87; probe-all (noise) path opens on the first
    // callback for any library, so a non-CM guest can prove liveness.
    // The flag gate (g_v89_syscall) is checked at use time, not here,
    // so opening the flag itself is harmless without the flag file.
    if (strstr(name, "libDexHelper.so") != nullptr ||
        strstr(name, "libdexjni.so") != nullptr) {
        if (!g_v89_window_open.exchange(true, std::memory_order_relaxed)) {
            LOGI("V89 WINDOW opened by=%s", name);
        }
    } else if (g_v87_probe_all) {
        if (!g_v89_window_open.exchange(true, std::memory_order_relaxed)) {
            LOGI("V89 WINDOW opened (probe-all) by=%s", name);
        }
    }

    // Skip the linker itself
    if (strstr(name, "linker") != nullptr) {
        g_native_stats.libs_skipped_system.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    // Skip vDSO and other kernel-mapped objects (no valid GOT to patch)
    if (strstr(name, "vdso") != nullptr) {
        g_native_stats.libs_skipped_system.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    if (strstr(name, "[vdso]") != nullptr) {
        g_native_stats.libs_skipped_system.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    // v57: never GOT-patch the CM guest's SecNeo mini-linker stub for
    // file I/O — its post-load file/JNI plumbing must stay pristine
    // (see the g_proc_spoof_suspended note above). Keyed to the armed
    // guest so other guests' libDexHelper.so (e.g. Unicom's) is
    // unaffected. v87 exception: patch ONLY the mmap entry, so the
    // Tier 1 probe can see the loader's own mappings; every other
    // symbol stays exempt. v89 extends the exception to mprotect so
    // the GOT control witness can see the stub's PLT mprotect calls;
    // raw-svc calls from the stub stay invisible to GOT hooks by nature.
    if (strstr(name, "libDexHelper.so") != nullptr &&
        g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity") {
        LOGI("install_hooks: libDexHelper.so mmap+mprotect-only patch "
             "(SecNeo stub exempt from file-I/O hooks, pkg=%s)",
             g_spoofed_package_name.c_str());
        const ElfW(Dyn)* dynamic = nullptr;
        for (int i = 0; i < info->dlpi_phnum; i++) {
            if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
                dynamic = reinterpret_cast<const ElfW(Dyn)*>(
                    info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
                break;
            }
        }
        if (dynamic != nullptr) {
            patch_library_got(info->dlpi_addr, name, dynamic, "mmap");
            patch_library_got(info->dlpi_addr, name, dynamic, "mprotect");
        }
        g_native_stats.libs_patched.fetch_add(1, std::memory_order_relaxed);
        if (info->dlpi_addr != 0) g_patched_bases.insert(info->dlpi_addr);
        return 0;
    }

    // Skip libraries that commonly have RELRO-protected GOTs causing issues.
    // 例外：加载监视名单内的库必须继续（否则 M1 永远打不上 libart 的 android_dlopen_ext）。
    {
        if (nextvm::libfilter::is_hardcoded_skip_lib(
                name, g_load_monitor.load(std::memory_order_relaxed))) {
            g_native_stats.libs_skipped_system.fetch_add(1, std::memory_order_relaxed);
            return 0;
        }
    }
    if (strstr(name, "libhwbinder") != nullptr) {
        g_native_stats.libs_skipped_system.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }

    // Find PT_DYNAMIC segment
    const ElfW(Dyn)* dynamic = nullptr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dynamic = reinterpret_cast<const ElfW(Dyn)*>(
                info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }

    if (dynamic != nullptr) {
        // 白名单未下发时系统库先被跳过；记入 g_skipped_libs，等 nativeSetLibAllow
        // 下发后由 repatch_loaded_libs() 重评（配置晚于库加载，这是事实时序）。
        const bool applied = patch_library_got(info->dlpi_addr, name, dynamic);
        // libs_patched 维持旧语义：过回调即计数（不管是否真打上槽），基线判据依赖它
        g_native_stats.libs_patched.fetch_add(1, std::memory_order_relaxed);
        if (applied || ns_lib_allow_configured()) {
            if (info->dlpi_addr != 0) g_patched_bases.insert(info->dlpi_addr);
        } else if (info->dlpi_addr != 0) {
            g_skipped_libs.insert(info->dlpi_addr);
            g_skipped_names[info->dlpi_addr] = name;
        }
        return 0;
    }

    g_native_stats.libs_patched.fetch_add(1, std::memory_order_relaxed);
    if (info->dlpi_addr != 0) g_patched_bases.insert(info->dlpi_addr);

    return 0;
}

/**
 * Install GOT/PLT hooks into all currently loaded shared objects.
 */
static bool install_plt_hooks() {
    LOGI("Installing PLT hooks via GOT patching...");

    // Resolve original function pointers first (before hooking)
    if (!real_open)
        real_open = (orig_open_t)dlsym(RTLD_DEFAULT, "open");
    if (!real_openat)
        real_openat = (orig_openat_t)dlsym(RTLD_DEFAULT, "openat");
    if (!real_access)
        real_access = (orig_access_t)dlsym(RTLD_DEFAULT, "access");
    if (!real_stat)
        real_stat = (orig_stat_t)dlsym(RTLD_DEFAULT, "stat");
    if (!real_lstat)
        real_lstat = (orig_lstat_t)dlsym(RTLD_DEFAULT, "lstat");
    if (!real_readlink)
        real_readlink = (orig_readlink_t)dlsym(RTLD_DEFAULT, "readlink");
    if (!real_fopen)
        real_fopen = (orig_fopen_t)dlsym(RTLD_DEFAULT, "fopen");
    if (!real_system_property_get)
        real_system_property_get = (orig_system_property_get_t)dlsym(
            RTLD_DEFAULT, "__system_property_get");
    if (!real_dlopen)
        real_dlopen = (orig_dlopen_t)dlsym(RTLD_DEFAULT, "dlopen");
    if (!real_android_dlopen_ext)
        real_android_dlopen_ext = (orig_android_dlopen_ext_t)dlsym(
            RTLD_DEFAULT, "android_dlopen_ext");
    if (!real_dl_iterate_phdr)
        real_dl_iterate_phdr = (orig_dl_iterate_phdr_t)dlsym(
            RTLD_DEFAULT, "dl_iterate_phdr");
    if (!real_ptrace)
        real_ptrace = (orig_ptrace_t)dlsym(RTLD_DEFAULT, "ptrace");
    if (!real_syscall)
        real_syscall = (orig_syscall_t)dlsym(RTLD_DEFAULT, "syscall");
    if (!real_fork)
        real_fork = (orig_fork_t)dlsym(RTLD_DEFAULT, "fork");
    if (!real_opendir)
        real_opendir = (orig_opendir_t)dlsym(RTLD_DEFAULT, "opendir");
    real_mkdir = (orig_mkdir_t)dlsym(RTLD_DEFAULT, "mkdir");
    real_mkdirat = (orig_mkdirat_t)dlsym(RTLD_DEFAULT, "mkdirat");
    real_unlink = (orig_unlink_t)dlsym(RTLD_DEFAULT, "unlink");
    real_unlinkat = (orig_unlinkat_t)dlsym(RTLD_DEFAULT, "unlinkat");
    real_rename = (orig_rename_t)dlsym(RTLD_DEFAULT, "rename");
    if (!real_mmap)
        real_mmap = (orig_mmap_t)dlsym(RTLD_DEFAULT, "mmap");
    if (!real_mprotect)
        real_mprotect = (orig_mprotect_t)dlsym(RTLD_DEFAULT, "mprotect");
    if (!real_connect)
        real_connect = (orig_connect_t)dlsym(RTLD_DEFAULT, "connect");
    if (!real_getaddrinfo)
        real_getaddrinfo =
            (orig_getaddrinfo_t)dlsym(RTLD_DEFAULT, "getaddrinfo");

    if (!real_open || !real_openat || !real_access || !real_stat ||
        !real_connect || !real_getaddrinfo) {
        LOGE("Failed to resolve one or more libc functions via dlsym");
        return false;
    }

    // Iterate all loaded libraries and patch GOT entries
    {
        std::lock_guard<std::mutex> lock(g_patch_mutex);
        dl_iterate_phdr(install_hooks_callback, nullptr);
    }

    LOGI("PLT hooks installed successfully");
    return true;
}

// Seccomp raw-syscall diagnostic: forward declaration (impl below).
// Refreshed after every late-patch pass so libraries loaded by the
// guest (e.g. a packer's .so) become attributable in the trap log.
static void sc_refresh_modules();

/**
 * 白名单下发后，重评"因白名单尚未下发而跳过"的库（只对命中的库补 patch）。
 * 这是 g_skipped_libs 的唯一消费点；无命中则零开销。
 */
static void repatch_loaded_libs() {
    if (!g_initialized) return;
    std::vector<std::pair<uintptr_t, std::string>> todo;
    {
        std::lock_guard<std::mutex> lock(g_allow_mutex);
        if (g_lib_allow_libs.empty()) return;
        for (const auto& kv : g_skipped_names) {
            if (ns_lib_allow_hit_locked(kv.second.c_str())) todo.emplace_back(kv.first, kv.second);
        }
    }
    if (todo.empty()) return;

    size_t patched = 0;
    for (const auto& item : todo) {
        struct Ctx {
            uintptr_t base;
            bool applied;
        } ctx{item.first, false};
        dl_iterate_phdr(
            [](struct dl_phdr_info* info, size_t, void* data) -> int {
                Ctx* c = static_cast<Ctx*>(data);
                if (info->dlpi_addr != c->base) return 0;
                const ElfW(Dyn)* dyn = nullptr;
                for (int i = 0; i < info->dlpi_phnum; i++) {
                    if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
                        dyn = reinterpret_cast<const ElfW(Dyn)*>(
                            info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
                        break;
                    }
                }
                if (dyn != nullptr) {
                    c->applied = patch_library_got(info->dlpi_addr, info->dlpi_name, dyn);
                    if (c->applied) g_patched_bases.insert(info->dlpi_addr);
                }
                return 1;
            },
            &ctx);
        if (ctx.applied) ++patched;
    }
    {
        std::lock_guard<std::mutex> lock(g_allow_mutex);
        for (const auto& item : todo) {
            g_skipped_libs.erase(item.first);
            g_skipped_names.erase(item.first);
        }
    }
    LOGI("repatch_loaded_libs: candidates=%zu patched=%zu", todo.size(), patched);
}

/**
 * F1+F2：在 dlopen 返回点**只 patch 刚加载的那一个库**。
 *
 * 定位用 **basename 匹配**：`filename` 的形态很杂（相对名、系统绝对路径、
 * 沙箱路径、以及 `...apk!/lib/...` 这种 APK 内路径），而 `dlpi_name` 总是解压后的真实路径。
 * 取 filename 的最后一段（并剥掉 "!/" 前缀）后，与 `dlpi_name` 做 "/<basename>" 结尾匹配 ——
 * 这样四类形态都能命中。
 *
 * 并发：`g_patch_mutex` 用 `try_lock`——异步 pass 可能正持锁遍历并触发 linker 锁，
 * 此时若阻塞等待会与 `dlopen` 的 linker 锁形成死锁。拿不到就返回 `kLocked`，由调用方投异步。
 */
namespace {
struct JustLoadedCtx {
    char base[256];
    bool patched;
};
}  // namespace

static int patch_just_loaded_cb(struct dl_phdr_info* info, size_t, void* data) {
    JustLoadedCtx* c = static_cast<JustLoadedCtx*>(data);
    if (info->dlpi_name == nullptr || info->dlpi_name[0] == '\0') return 0;
    if (!nextvm::libname::tail_match(info->dlpi_name, c->base)) return 0;
    const ElfW(Dyn)* dyn = nullptr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const ElfW(Dyn)*>(
                info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (dyn != nullptr) {
        c->patched = patch_library_got(info->dlpi_addr, info->dlpi_name, dyn);
        if (info->dlpi_addr != 0) g_patched_bases.insert(info->dlpi_addr);
    }
    return 1;  // 找到即停
}

// 观察器（无功能副作用）：非 ELF 后缀的加载（这些本来就不在 dl_iterate_phdr 里）
static bool looks_like_non_elf(const char* filename) {
    if (filename == nullptr) return false;
    return strstr(filename, ".dex") != nullptr || strstr(filename, ".oat") != nullptr ||
           strstr(filename, ".vdex") != nullptr || strstr(filename, ".apk") != nullptr ||
           strstr(filename, ".art") != nullptr;
}

static JustLoadedResult patch_just_loaded(const char* filename) {
    if (filename == nullptr || filename[0] == '\0' || !g_initialized) {
        return JustLoadedResult::kNotFound;
    }
    std::unique_lock<std::mutex> lock(g_patch_mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        g_native_stats.sync_miss_locked.fetch_add(1, std::memory_order_relaxed);
        return JustLoadedResult::kLocked;   // 异步 pass 正在跑：交给它
    }

    JustLoadedCtx c{};
    nextvm::libname::basename_of(filename, c.base, sizeof(c.base));
    if (c.base[0] == '\0') return JustLoadedResult::kNotFound;

    const auto t0 = std::chrono::steady_clock::now();
    dl_iterate_phdr(patch_just_loaded_cb, &c);
    const auto us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0).count());

    g_native_stats.sync_patch_calls.fetch_add(1, std::memory_order_relaxed);
    if (us > 5000) g_native_stats.sync_patch_slow.fetch_add(1, std::memory_order_relaxed);
    if (c.patched) return JustLoadedResult::kPatched;

    g_native_stats.sync_miss_notfound.fetch_add(1, std::memory_order_relaxed);
    if (looks_like_non_elf(filename)) {
        g_native_stats.sync_miss_dex.fetch_add(1, std::memory_order_relaxed);
    }
    return JustLoadedResult::kNotFound;
}

/**
 * Re-run the GOT patch pass so libraries loaded after nativeInit
 * (via dlopen / android_dlopen_ext / Runtime.nativeLoad) receive the
 * same hooks as startup libraries. Idempotent: libraries already
 * processed are skipped via g_patched_bases.
 */
static void patch_newly_loaded_libraries() {
    static thread_local bool in_pass = false;
    if (in_pass || !g_initialized) return;
    in_pass = true;

    size_t added = 0;
    {
        std::lock_guard<std::mutex> lock(g_patch_mutex);
        size_t before = g_patched_bases.size();
        dl_iterate_phdr(install_hooks_callback, nullptr);
        added = g_patched_bases.size() - before;
    }
    if (added > 0) {
        LOGI("Late-patch: GOT hooks applied to %zu newly loaded librar%s",
             added, added == 1 ? "y" : "ies");
    }
    g_native_stats.late_passes.fetch_add(1, std::memory_order_relaxed);
    g_native_stats.late_libs_added.fetch_add(
        static_cast<int>(added), std::memory_order_relaxed);

    sc_refresh_modules();
    in_pass = false;
}

/**
 * 异步 patch 线程（2026-11-29）。
 *
 * hook 内只 request_patch_pass()；实际遍历 8000 库 + mprotect 全部在这里做，
 * 从而把 `dlopen` 返回点还给调用方（GPU/ART/WebView 的初始化时序不再被打断）。
 * 等待上限 200ms 只是兜底（正常情况下 notify 立刻唤醒，延迟几十 µs）。
 */
static void patch_thread_main() {
    for (;;) {
        {
            std::unique_lock<std::mutex> lk(g_patch_req_mu);
            g_patch_req_cv.wait_for(lk, std::chrono::milliseconds(200), [] {
                return g_patch_dirty.load(std::memory_order_acquire);
            });
            if (!g_patch_dirty.exchange(false, std::memory_order_acq_rel)) continue;
        }
        // 去抖：等到"连续 kPatchQuietMs 无新请求"再开跑，总等待不超过 kPatchMaxWaitMs。
        // 这样 app 启动期间成百上千次 dlopen 会被合并成少数几趟 pass。
        {
            const auto start = std::chrono::steady_clock::now();
            int quiet_ms = 0;
            while (quiet_ms < kPatchQuietMs) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                if (g_patch_dirty.exchange(false, std::memory_order_acq_rel)) {
                    quiet_ms = 0;  // 又有新请求：重新计时
                } else {
                    quiet_ms += 10;
                }
                const auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - start)
                                        .count();
                if (waited >= kPatchMaxWaitMs) break;
            }
            g_patch_dirty.store(false, std::memory_order_release);
        }
        const uint64_t n = g_patch_passes.fetch_add(1, std::memory_order_relaxed) + 1;
        patch_newly_loaded_libraries();
        // 每 20 次打一行，避免刷爆 hook-syms.log
        if (n == 1 || n % 20 == 0) {
            char line[192];
            snprintf(line, sizeof(line),
                     "patch async pass #%llu req=%llu done\n",
                     static_cast<unsigned long long>(n),
                     static_cast<unsigned long long>(
                         g_patch_requests.load(std::memory_order_relaxed)));
            ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
        }
    }
}

static void start_patch_thread_once() {
    static std::atomic<bool> started{false};
    if (started.exchange(true)) return;
    std::thread(patch_thread_main).detach();
    ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log",
                       "patch async thread started\n");
}

// ==================== Java 层 open/access 环形缓冲 ====================
// 类型与声明在 state.h（N-1 搬出）；锁由调用方持有。
// 必须定义在 extern "C" 之外：C++ 类型（模板/互斥量）不能有 C language linkage。
nextvm::diag::OverwriteRing<JavaIoRecord, JAVA_IO_RECENT_CAP> g_java_io_recent_ring;
std::mutex g_java_io_recent_mu;

// ==================== JNI Bridge ====================

extern "C" {

/**
 * Initialize the native hook engine.
 * Resolves original function pointers and installs GOT/PLT hooks.
 */
JNIEXPORT jboolean JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeInit(
    JNIEnv* env, jobject thiz)
{
    (void)env; (void)thiz;
    std::lock_guard<std::mutex> lock(g_mutex);

    if (g_initialized) {
        LOGI("Native hook engine already initialized");
        return JNI_TRUE;
    }

    LOGI("Initializing NEXTVM native hook engine...");

    // Install PLT hooks via GOT patching
    g_hooks_installed = install_plt_hooks();
    if (!g_hooks_installed) {
        LOGW("GOT/PLT hooking failed — falling back to Java-level hooks only");
    }

    g_initialized = true;
    LOGI("Native hook engine initialized (hooks_installed=%d)", g_hooks_installed);
    // 异步 patch 线程：dlopen 返回路径上只置 dirty，实际遍历在这里做。
    start_patch_thread_once();
    return JNI_TRUE;
}

/**
 * Add a path redirection rule.
 */

/* 文件系统 hook 的计数快照 */
JNIEXPORT jstring JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeGetFsStats(
    JNIEnv* env, jobject thiz)
{
    (void)thiz;
    char buf[320];
    snprintf(buf, sizeof(buf),
             "mkdir=%d/%d/%d opendir=%d/%d/%d unlink=%d/%d/%d rename=%d/%d/%d logs=%d",
             g_fs_mkdir_stats.total.load(), g_fs_mkdir_stats.translated.load(),
             g_fs_mkdir_stats.fail.load(),
             g_fs_opendir_stats.total.load(), g_fs_opendir_stats.translated.load(),
             g_fs_opendir_stats.fail.load(),
             g_fs_unlink_stats.total.load(), g_fs_unlink_stats.translated.load(),
             g_fs_unlink_stats.fail.load(),
             g_fs_rename_stats.total.load(), g_fs_rename_stats.translated.load(),
             g_fs_rename_stats.fail.load(),
             g_fs_logs.load());
    return env->NewStringUTF(buf);
}

/* 关键过程统计（插桩）：一次一行 key=value，供 Kotlin 落 debug-trace.log。 */
JNIEXPORT jstring JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeGetHookStats(
    JNIEnv* env, jobject thiz)
{
    (void)thiz;
    char buf[768];
    snprintf(buf, sizeof(buf),
             "libs=%d patched=%d applied=%d slots=%d "
             "skipped_self=%d skipped_system=%d "
             "skipped_self_host=%d skipped_graphics=%d skipped_syslib=%d "
             "late_passes=%d late_libs=%d spoof=%d maps_lines=%d maps_hidden=%d "
             "patch_merged=%d sync_patch=%d sync_slow=%d "
             "sync_locked=%d sync_nf=%d sync_nf_dex=%d "
             "rules=%zu diag_no_xlat=%llu patch_req=%llu patch_pass=%llu",
             g_native_stats.libs_scanned.load(),
             g_native_stats.libs_patched.load(),
             g_native_stats.libs_applied.load(),
             g_native_stats.slots_patched.load(),
             g_native_stats.libs_skipped_self.load(),
             g_native_stats.libs_skipped_system.load(),
             g_native_stats.libs_skipped_self_host.load(),
             g_native_stats.libs_skipped_graphics.load(),
             g_native_stats.libs_skipped_syslib.load(),
             g_native_stats.late_passes.load(),
             g_native_stats.late_libs_added.load(),
             g_native_stats.spoof_calls.load(),
             g_native_stats.maps_lines.load(),
             g_native_stats.maps_hidden.load(),
             g_native_stats.patch_merged.load(),
             g_native_stats.sync_patch_calls.load(),
             g_native_stats.sync_patch_slow.load(),
             g_native_stats.sync_miss_locked.load(),
             g_native_stats.sync_miss_notfound.load(),
             g_native_stats.sync_miss_dex.load(),
             g_path_redirects.size(),
             static_cast<unsigned long long>(g_diag_no_xlat.load()),
             static_cast<unsigned long long>(g_patch_requests.load()),
             static_cast<unsigned long long>(g_patch_passes.load()));
    return env->NewStringUTF(buf);
}

/* N2-C 第 2 步：bind 之后由 Kotlin 侧主动触发一次延迟 patch（修复 L6 触发链断裂）。
 * 返回 true 表示已执行；实际新增库数见 hook stats 的 late_libs。 */
JNIEXPORT jboolean JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativePatchNewlyLoaded(
    JNIEnv* env, jobject thiz)
{
    (void)env;
    (void)thiz;
    if (!g_initialized) return JNI_FALSE;
    patch_newly_loaded_libraries();
    return JNI_TRUE;
}

/* G3：白名单由管理器（NativeHookBridge.setupLibAllow）在 bind 前下发。
 * 参数均为逗号分隔；空串表示"不启用/不限制"。下发后立即重评已加载但被跳过的库。 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeSetLibAllow(
    JNIEnv* env, jobject thiz, jstring pkgAllow, jstring libAllow, jstring symAllow)
{
    (void)thiz;
    auto toStd = [env](jstring s) -> std::string {
        if (s == nullptr) return {};
        const char* c = env->GetStringUTFChars(s, nullptr);
        std::string out = (c != nullptr) ? c : "";
        if (c != nullptr) env->ReleaseStringUTFChars(s, c);
        return out;
    };
    const std::string pkg = toStd(pkgAllow);
    const std::string libs = toStd(libAllow);
    const std::string syms = toStd(symAllow);
    {
        std::lock_guard<std::mutex> lock(g_allow_mutex);
        g_lib_allow_pkg = pkg;
        g_lib_allow_libs = libs;
        g_lib_allow_syms = syms;
    }
    // observe-only 快路径（2026-12-14）：pkg 命中 PKG_ALLOW（或 pkg 为空）且 libs 非空才 arm。
    {
        const bool pkg_hit = pkg.empty() ||
            (!g_spoofed_package_name.empty() &&
             nextvm::libfilter::list_matches(pkg.c_str(), g_spoofed_package_name.c_str()));
        g_observe_armed.store(!libs.empty() && pkg_hit, std::memory_order_relaxed);
    }
    LOGI("libAllow set: pkg='%s' libs='%s' syms='%s' observeArmed=%d", pkg.c_str(), libs.c_str(),
         syms.c_str(), static_cast<int>(g_observe_armed.load(std::memory_order_relaxed)));
    repatch_loaded_libs();
}

/**
 * 下发"诊断路径前缀"（永不翻译）。
 *
 * 语义：命中这些前缀的路径，redirect_path() 直接返回空 => 所有 hook 都不翻译。
 * 前缀必须以 '/' 结尾；超过 kMaxRoots 条的忽略。传空串表示清空。
 * 说明见 docs/输出/变更/20261128-分层开关与日志配置计划.md §4.1
 */
extern "C" JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeSetDiagRoots(JNIEnv* env, jclass, jstring csv) {
    if (csv == nullptr) return;
    const char* raw = env->GetStringUTFChars(csv, nullptr);
    if (raw == nullptr) return;

    auto* store = new (std::nothrow) DiagRootsStore();
    if (store != nullptr) {
        const int n = nextvm::diag::parse_roots(raw, store->arena, sizeof(store->arena), &store->roots);
        g_diag_store = store;
        g_diag_roots.store(n > 0 ? &store->roots : nullptr, std::memory_order_release);
        // 落文件：guest 进程的 LOGI 会被 ROM 吞（见 AGENTS「等待约定」），必须走诊断文件
        char line[512];
        snprintf(line, sizeof(line), "diag roots set: count=%d csv=%s\n", n, raw);
        ns_write_diag_line("/data/user/0/com.nextvm.app/files/checks.log", line);
        LOGI("diag roots set: count=%d csv=%s", n, raw);
    } else {
        LOGW("diag roots: OOM, ignored");
    }
    env->ReleaseStringUTFChars(csv, raw);
}

/* 加载监视开关：true = 放行 libart/libdl 的"加载入口"符号（各 1 个）。 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeSetLoadMonitor(
    JNIEnv* env, jobject thiz, jboolean enable)
{
    (void)env; (void)thiz;
    const bool on = enable == JNI_TRUE;
    g_load_monitor.store(on, std::memory_order_relaxed);
    LOGI("load monitor %s", on ? "enabled" : "disabled");
    if (on) {
        // 首趟 nativeInit 早于本开关下发（初始 false），这里补一次全量扫描，
        // 否则 libart/libdl 的槽要等到 200ms 轮询才打上。
        patch_newly_loaded_libraries();
        char line[160];
        snprintf(line, sizeof(line), "load monitor enabled: pass done\n");
        ns_write_diag_line("/data/user/0/com.nextvm.app/files/hook-syms.log", line);
    }
}

/* 最近 N 条「命中翻译 / 失败」的记录，每行：op err=<n> from -> to */
JNIEXPORT jstring JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeGetFsRecent(
    JNIEnv* env, jobject thiz)
{
    (void)thiz;
    std::string out;
    {
        std::lock_guard<std::mutex> guard(g_fs_recent_mu);
        const int count = g_fs_recent_ring.seq();
        const int start = count > FS_RECENT_CAP ? count - FS_RECENT_CAP : 0;
        for (int i = start; i < count; ++i) {
            const FsRecord& r = g_fs_recent_ring.at(i);
            char line[420];
            snprintf(line, sizeof(line), "%s err=%d %s -> %s\n",
                     r.op, r.err, r.from, r.to);
            out += line;
        }
    }
    return env->NewStringUTF(out.c_str());
}

JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeResetFsStats(
    JNIEnv* env, jobject thiz)
{
    (void)env; (void)thiz;
    g_fs_mkdir_stats.reset();
    g_fs_opendir_stats.reset();
    g_fs_unlink_stats.reset();
    g_fs_rename_stats.reset();
    g_fs_logs.store(0);
    std::lock_guard<std::mutex> guard(g_fs_recent_mu);
    g_fs_recent_ring.reset();
}

JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeAddPathRedirection(
    JNIEnv* env, jobject thiz, jstring sourcePath, jstring targetPath)
{
    (void)thiz;
    const char* src = env->GetStringUTFChars(sourcePath, nullptr);
    const char* tgt = env->GetStringUTFChars(targetPath, nullptr);

    if (src && tgt) {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_path_redirects[std::string(src)] = std::string(tgt);
        LOGI("Path redirect added: %s -> %s", src, tgt);
    }

    if (src) env->ReleaseStringUTFChars(sourcePath, src);
    if (tgt) env->ReleaseStringUTFChars(targetPath, tgt);
}

/**
 * Remove a path redirection rule.
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeRemovePathRedirection(
    JNIEnv* env, jobject thiz, jstring sourcePath)
{
    (void)thiz;
    const char* src = env->GetStringUTFChars(sourcePath, nullptr);

    if (src) {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_path_redirects.erase(std::string(src));
        LOGI("Path redirect removed: %s", src);
    }

    if (src) env->ReleaseStringUTFChars(sourcePath, src);
}

/**
 * Clear all path redirection rules.
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeClearPathRedirections(
    JNIEnv* env, jobject thiz)
{
    (void)env; (void)thiz;
    std::lock_guard<std::mutex> lock(g_mutex);
    g_path_redirects.clear();
    LOGI("All path redirects cleared");
}

/**
 * Set up /proc/self spoofing at native level.
 * Spoofs cmdline, comm, exe, and maps filtering.
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeSpoofProcSelf(
    JNIEnv* env, jobject thiz, jint pid, jstring packageName)
{
    (void)thiz;
    const char* pkg = env->GetStringUTFChars(packageName, nullptr);
    if (pkg) {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_spoofed_pid = pid;
        g_spoofed_package_name = std::string(pkg);
        // v86: arm the real-maps control experiment for the CM guest
        // only, when the supervisor flag file is present. Read at
        // spoof-setup time, before any guest code (incl. the loader)
        // reads /proc/self/maps.
        if (g_spoofed_package_name ==
            "com.greenpoint.android.mc10086.activity") {
            int f1 = open(
                "/data/user/0/com.nextvm.app/files/sc-maps-real",
                O_RDONLY);
            int f2 = -1;
            if (f1 < 0) {
                f2 = open(
                    "/data/data/com.nextvm.app/files/sc-maps-real",
                    O_RDONLY);
            }
            if (f1 >= 0 || f2 >= 0) g_v86_maps_real = true;
            if (f1 >= 0) close(f1);
            if (f2 >= 0) close(f2);
        }
        // v87: arm the mmap probe for any guest when the supervisor
        // flag file is present (Unicom noise run); the CM gate in
        // hooked_mmap applies when the flag is absent.
        {
            int p1 = open(
                "/data/user/0/com.nextvm.app/files/sc-mmap-probe",
                O_RDONLY);
            int p2 = -1;
            if (p1 < 0) {
                p2 = open(
                    "/data/data/com.nextvm.app/files/sc-mmap-probe",
                    O_RDONLY);
            }
            if (p1 >= 0 || p2 >= 0) g_v87_probe_all = true;
            if (p1 >= 0) close(p1);
            if (p2 >= 0) close(p2);
        }
        LOGI("/proc/self spoof set: pid=%d, pkg=%s", pid, pkg);
        env->ReleaseStringUTFChars(packageName, pkg);
    }
}

/**
 * v57: suspend/resume /proc/self spoofing (see g_proc_spoof_suspended).
 * MUST match Kotlin: nativeSetProcSpoofSuspended(suspended: Boolean)
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeSetProcSpoofSuspended(
    JNIEnv* env, jobject thiz, jboolean suspended)
{
    (void)env; (void)thiz;
    g_proc_spoof_suspended.store(suspended == JNI_TRUE,
                                  std::memory_order_relaxed);
    LOGI("/proc spoof suspended=%d", suspended == JNI_TRUE ? 1 : 0);
}

/**
 * v59: read the REAL /proc/self/maps using raw syscalls only.
 * This bypasses every read-path interception in the process: the
 * Java-layer fake file content (NativeHookBridge.fakeFileContent)
 * and the libc PLT hooks (hooked_open/openat/fopen) both sit above
 * the syscall layer, so what the kernel hands back here is ground
 * truth. Used by the SecNeo probe to decide whether the China
 * Mobile packer payload was ever really mapped/executed — the
 * question the Java-level maps snapshots (v56) provably cannot
 * answer. Returns nullptr on failure.
 * MUST match Kotlin: nativeReadRealMaps(): String?
 */
JNIEXPORT jstring JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeReadRealMaps(
    JNIEnv* env, jclass clazz)
{
    (void)clazz;
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/maps",
                          O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        LOGI("realmaps: raw openat failed errno=%d", errno);
        return nullptr;
    }
    std::string out;
    char buf[16384];
    for (;;) {
        ssize_t n = (ssize_t)syscall(SYS_read, fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            LOGI("realmaps: raw read failed errno=%d", errno);
            syscall(SYS_close, fd);
            return nullptr;
        }
        if (n == 0) break;
        out.append(buf, (size_t)n);
        if (out.size() > (4u << 20)) break;  // sanity cap: 4 MiB
    }
    syscall(SYS_close, fd);
    return env->NewStringUTF(out.c_str());
}

/**
 * Rename the calling thread/process to the guest's process name:
 * prctl(PR_SET_NAME) sets the kernel comm, which is what /proc/self/stat,
 * /proc/self/status (Name), task/<tid>/comm and ps all report. Doing it
 * at the source makes the identity right on channels no read-path hook
 * can cover (e.g. the guest's forked children inspecting their parent,
 * or anything reading /proc from outside the hooked libraries).
 * MUST match Kotlin: nativeSetProcessName(name: String)
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeSetProcessName(
    JNIEnv* env, jobject thiz, jstring name)
{
    (void)thiz;
    const char* n = env->GetStringUTFChars(name, nullptr);
    if (n) {
        // Kernel comm holds at most 15 visible chars (TASK_COMM_LEN-1)
        char comm[16];
        strncpy(comm, n, sizeof(comm) - 1);
        comm[sizeof(comm) - 1] = '\0';
        prctl(PR_SET_NAME, comm, 0, 0, 0);
        LOGI("process renamed: comm=%s", comm);
        env->ReleaseStringUTFChars(name, n);
    }
}

/**
 * =====================================================================
 * Seccomp raw-syscall diagnostic
 * =====================================================================
 * Every /proc fake the GOT hooks serve sits behind libc. A library
 * that issues svc instructions directly (a standard anti-hook
 * technique for strong packers) never touches libc and always sees
 * the REAL /proc — which would perfectly explain why no amount of
 * read-path spoofing changed the SecNeo outcome.
 *
 * This installs a seccomp filter that TRAPs the path-bearing
 * syscalls (openat, openat2, readlinkat, faccessat, faccessat2,
 * newfstatat) process-wide. A SIGSYS handler attributes each trap to
 * the loaded module containing the svc PC, logs the interesting ones
 * (any /proc path, any call from a packer library, any unattributed
 * PC) to a diag file, then EMULATES the call unchanged through a
 * one-instruction trampoline — the only IP the filter lets through
 * for these numbers — and resumes the thread. Diagnostic only: no
 * result is ever altered. The handler uses no libc calls (manual
 * formatting, trampoline write), so it is safe on any thread.
 * =====================================================================
 */
#include <signal.h>
#include <ucontext.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>

#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64 0xC00000B7
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC 1
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 0
#endif
#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif

#if defined(__aarch64__)
// The trampoline: the only svc the filter allows for trapped numbers.
// x0 = nr, x1..x4 = syscall args (C calling convention); the asm
// shuffles them into syscall registers. nv_seccomp_svc_point is the
// exact address of the svc instruction, baked into the BPF program.
__asm__(
    ".text\n"
    ".globl nv_seccomp_svc\n"
    ".type nv_seccomp_svc, %function\n"
    "nv_seccomp_svc:\n"
    "    mov x8, x0\n"
    "    mov x0, x1\n"
    "    mov x1, x2\n"
    "    mov x2, x3\n"
    "    mov x3, x4\n"
    ".globl nv_seccomp_svc_point\n"
    "nv_seccomp_svc_point:\n"
    "    svc #0\n"
    "    ret\n");
extern "C" long nv_seccomp_svc(long nr, long a0, long a1, long a2, long a3);
extern "C" char nv_seccomp_svc_point;

namespace {

struct ScModule {
    uintptr_t lo, hi;
    char name[48];
};

// Guest package name captured at arm time for the handler's pure-C
// path rewriting (the std::string spoof globals are not handler-safe).
char g_sc_guest_pkg[128] = {0};
int sc_rewrite_fd_target(const char* in, char* out, int cap);

ScModule g_sc_modules[2048];
volatile int g_sc_module_count = 0;
volatile int g_sc_log_fd = -1;
volatile long g_sc_logged = 0;
struct sigaction g_sc_prev_action;
// v72: the SIGSYS handler's reentrancy gate was `__thread volatile
// int g_sc_in_handler` — same emutls first-touch family as
// hooked_syscall's in_hook (draft §4). It now uses nv_tid_acquire()
// (defined above hooked_syscall); no per-thread state here.

int sc_phdr_cb(struct dl_phdr_info* info, size_t, void*) {
    if (g_sc_module_count >= 2048) return 0;
    uintptr_t lo = ~static_cast<uintptr_t>(0), hi = 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr)& p = info->dlpi_phdr[i];
        if (p.p_type != PT_LOAD) continue;
        uintptr_t s = info->dlpi_addr + p.p_vaddr;
        uintptr_t e = s + p.p_memsz;
        if (s < lo) lo = s;
        if (e > hi) hi = e;
    }
    if (hi == 0) return 0;
    ScModule& m = g_sc_modules[g_sc_module_count];
    m.lo = lo;
    m.hi = hi;
    const char* n = (info->dlpi_name && info->dlpi_name[0]) ? info->dlpi_name : "[exe]";
    const char* base = n;
    for (const char* p = n; *p; p++) if (*p == '/') base = p + 1;
    size_t i = 0;
    for (; base[i] && i < sizeof(m.name) - 1; i++) m.name[i] = base[i];
    m.name[i] = 0;
    g_sc_module_count++;
    return 0;
}

const ScModule* sc_find(uintptr_t pc) {
    int count = g_sc_module_count;
    for (int i = 0; i < count; i++) {
        if (pc >= g_sc_modules[i].lo && pc < g_sc_modules[i].hi) return &g_sc_modules[i];
    }
    return nullptr;
}

const char* sc_strstr(const char* hay, const char* needle) {
    if (!*needle) return hay;
    for (const char* h = hay; *h; h++) {
        const char* a = h;
        const char* b = needle;
        while (*a && *b && *a == *b) { a++; b++; }
        if (!*b) return h;
    }
    return nullptr;
}

bool sc_streq(const char* a, const char* b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

void sc_app(char* buf, int& len, int cap, const char* s) {
    while (*s && len < cap - 1) buf[len++] = *s++;
}

void sc_app_dec(char* buf, int& len, int cap, long v) {
    unsigned long long u;
    if (v < 0) {
        if (len < cap - 1) buf[len++] = '-';
        u = static_cast<unsigned long long>(-(v + 1)) + 1;
    } else {
        u = static_cast<unsigned long long>(v);
    }
    char t[24];
    int n = 0;
    if (u == 0) t[n++] = '0';
    while (u) { t[n++] = static_cast<char>('0' + (u % 10)); u /= 10; }
    while (n > 0 && len < cap - 1) buf[len++] = t[--n];
}

void sc_app_hex(char* buf, int& len, int cap, unsigned long long v) {
    char t[20];
    int n = 0;
    if (v == 0) t[n++] = '0';
    while (v) {
        int d = static_cast<int>(v & 15);
        t[n++] = static_cast<char>(d < 10 ? '0' + d : 'a' + d - 10);
        v >>= 4;
    }
    while (n > 0 && len < cap - 1) buf[len++] = t[--n];
}

void sc_write_diag(long nr, const ScModule* mod, uintptr_t pc,
                   const char* path, long dirfd) {
    int fd = g_sc_log_fd;
    if (fd < 0) return;
    char buf[512];
    int len = 0;
    const int cap = static_cast<int>(sizeof(buf));
    sc_app(buf, len, cap, "SC");
    sc_app_dec(buf, len, cap, nr);
    sc_app(buf, len, cap, " tid=");
    sc_app_dec(buf, len, cap, nv_seccomp_svc(__NR_gettid, 0, 0, 0, 0));
    sc_app(buf, len, cap, " by=");
    if (mod) {
        sc_app(buf, len, cap, mod->name);
        sc_app(buf, len, cap, "+0x");
        sc_app_hex(buf, len, cap, pc - mod->lo);
    } else {
        sc_app(buf, len, cap, "?@0x");
        sc_app_hex(buf, len, cap, pc);
    }
    sc_app(buf, len, cap, " dirfd=");
    sc_app_dec(buf, len, cap, dirfd);
    sc_app(buf, len, cap, " path=");
    sc_app(buf, len, cap, path);
    sc_app(buf, len, cap, "\n");
    buf[len] = 0;
    nv_seccomp_svc(__NR_write, fd, reinterpret_cast<long>(buf), len, 0);
}

bool sc_is_trapped_nr(long nr) {
    return nr == __NR_openat || nr == __NR_openat2 || nr == __NR_readlinkat ||
           nr == __NR_faccessat || nr == __NR_faccessat2 || nr == __NR_newfstatat ||
           nr == __NR_unlinkat ||
           nr == 130 || nr == 131 || nr == 134 || nr == 135;
}

// v82 (B2): does this path name the guest's own apk copy under
// files/virtual/apks/? CM-gated exactly like F3: the gate lives
// here so both serving seats (NOTIF and the TRAP fallback) share
// one definition. launch104/105 established that ZWRisk.setup()
// unlinks this file inside the agree flow — on a stock install
// the same unlink targets /data/app and fails with EACCES, which
// the SDK silently lives with; in the sandbox the copy sits in a
// same-uid writable directory, so the unlink succeeds and the
// engine later dies loading resources from the vanished file.
bool sc_is_own_apk_path(const char* p) {
    if (p == nullptr) return false;
    if (!sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity")) {
        return false;
    }
    if (!sc_strstr(p, "/files/virtual/apks/")) return false;
    if (!sc_strstr(p, "com.greenpoint.android.mc10086.activity")) {
        return false;
    }
    int len = 0;
    while (p[len]) len++;
    return len >= 4 && sc_streq(p + len - 4, ".apk");
}

// v83 (log-only): does this path name a SecNeo loader lib?
// CM-gated exactly like sc_is_own_apk_path, so both serving seats
// share one definition. Substring match on purpose: the loader
// may open the lib by its stock path, by a guest-side path, or
// by a dirfd-relative bare filename — the basename is the stable
// part. This predicate only selects lines for logging; it never
// changes the call's outcome or path.
bool sc_is_v83_open_path(const char* p) {
    if (p == nullptr) return false;
    if (!sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity")) {
        return false;
    }
    return sc_strstr(p, "dexvmp") != nullptr ||
           sc_strstr(p, "dexjni") != nullptr ||
           sc_strstr(p, "DexHelper") != nullptr;
}

// v84 (B2 extension, launch109): does this path name a file inside
// the CM guest's own lib dir? The guest's main thread bulk-deletes
// its instance lib dir after agree — on a stock install the same
// unlink targets /data/app/.../lib and fails with EACCES, which the
// SDK silently lives with; in the sandbox the instance lib dir is
// same-uid writable, so the deletion succeeds and later loadLibrary
// calls die with "not found". Refuse exactly the lib-dir deletions
// a stock install would refuse: CM-gated, path inside a lib dir
// under the guest instance data dir or under the stock app path.
// Everything else (shared_prefs, databases, cache) is untouched —
// on stock those are writable and the app may delete them.
bool sc_is_v84_lib_path(const char* p) {
    if (p == nullptr) return false;
    if (!sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity")) {
        return false;
    }
    if (sc_strstr(p, "/lib/") == nullptr) return false;
    return sc_strstr(p, "/files/virtual/") != nullptr ||
           sc_strstr(p, "/data/app/") != nullptr;
}

// ---- Phase 1b: serve rewritten /proc maps from the handler ----
// The shell reads /proc/self/maps through direct svc openat; feed it
// a memfd holding the transformed content (same rules as the GOT
// layer: guest virtual paths rewritten to stock-install form, lines
// belonging to the host/hook engine dropped). Pure C, trampoline
// syscalls only, static buffers under a spinlock.
const int kScMapsCap = 768 * 1024;
char g_sc_maps_raw[768 * 1024];
char g_sc_maps_out[768 * 1024];
volatile int g_sc_maps_lock = 0;

bool sc_path_is_maps(const char* p) {
    if (sc_streq(p, "/proc/self/maps")) return true;
    if (p[0] == '/' && p[1] == 'p' && p[2] == 'r' && p[3] == 'o' &&
        p[4] == 'c' && p[5] == '/' && p[6] >= '0' && p[6] <= '9') {
        int i = 6;
        while (p[i] >= '0' && p[i] <= '9') i++;
        return sc_streq(p + i, "/maps");
    }
    return false;
}

long sc_serve_maps(long oflags) {
    if ((oflags & 3) != 0) return -1;  // O_RDONLY only
    while (__sync_lock_test_and_set(&g_sc_maps_lock, 1)) {
    }
    static const char kSelfMaps[] = "/proc/self/maps";
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(kSelfMaps), 0, 0);
    if (fd < 0) {
        __sync_lock_release(&g_sc_maps_lock);
        return -1;
    }
    long total = 0;
    while (total < kScMapsCap) {
        long n = nv_seccomp_svc(__NR_read, fd,
                                reinterpret_cast<long>(g_sc_maps_raw + total),
                                kScMapsCap - total, 0);
        if (n < 0) { total = -1; break; }
        if (n == 0) break;
        total += n;
    }
    nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
    if (total <= 0 || total >= kScMapsCap) {
        __sync_lock_release(&g_sc_maps_lock);
        return -1;
    }
    static const char* kHidden[] = {"nextvm", "lsplant", "dobby", "bhook",
                                    "xhook", "substrate", "xposed"};
    long olen = 0;
    long pos = 0;
    while (pos < total) {
        long eol = pos;
        while (eol < total && g_sc_maps_raw[eol] != '\n') eol++;
        if (eol < total) eol++;  // include newline
        // Locate the pathname: first '/' after the inode column —
        // approximated by the first '/' in the line (the address and
        // perms fields contain none).
        long ps = -1;
        for (long i = pos; i < eol; i++) {
            if (g_sc_maps_raw[i] == '/') { ps = i; break; }
        }
        bool drop = false;
        char rw[512];
        int rlen = -1;
        long path_len = 0;
        if (ps >= 0) {
            path_len = eol - ps;
            if (path_len > 0 && g_sc_maps_raw[eol - 1] == '\n') path_len--;
            if (path_len > 500) path_len = 0;  // leave unrewritten
            if (path_len > 0) {
                char pbuf[512];
                for (long i = 0; i < path_len; i++) pbuf[i] = g_sc_maps_raw[ps + i];
                pbuf[path_len] = 0;
                if (sc_strstr(pbuf, "/files/virtual/apks/") ||
                    sc_strstr(pbuf, "/files/virtual/data/")) {
                    rlen = sc_rewrite_fd_target(pbuf, rw, 500);
                } else {
                    for (int k = 0; k < 7; k++) {
                        if (sc_strstr(pbuf, kHidden[k])) { drop = true; break; }
                    }
                }
            }
        }
        if (!drop) {
            long head = (ps >= 0) ? (ps - pos) : (eol - pos);
            if (olen + head + (rlen > 0 ? rlen : 0) + 2 >= kScMapsCap) {
                __sync_lock_release(&g_sc_maps_lock);
                return -1;
            }
            for (long i = 0; i < head; i++) g_sc_maps_out[olen++] = g_sc_maps_raw[pos + i];
            if (ps >= 0 && rlen > 0) {
                for (int i = 0; i < rlen; i++) g_sc_maps_out[olen++] = rw[i];
                g_sc_maps_out[olen++] = '\n';
            } else if (ps >= 0) {
                for (long i = ps; i < eol; i++) g_sc_maps_out[olen++] = g_sc_maps_raw[i];
            }
        }
        pos = eol;
    }
    long mfd = nv_seccomp_svc(__NR_memfd_create,
                              reinterpret_cast<long>("jit-cache"),
                              (oflags & 02000000) ? 1 : 0, 0, 0);
    if (mfd < 0) {
        __sync_lock_release(&g_sc_maps_lock);
        return -1;
    }
    long written = 0;
    bool ok = true;
    while (written < olen) {
        long n = nv_seccomp_svc(__NR_write, mfd,
                                reinterpret_cast<long>(g_sc_maps_out + written),
                                olen - written, 0);
        if (n <= 0) { ok = false; break; }
        written += n;
    }
    if (ok) nv_seccomp_svc(__NR_lseek, mfd, 0, 0, 0);
    if (!ok) {
        nv_seccomp_svc(__NR_close, mfd, 0, 0, 0);
        __sync_lock_release(&g_sc_maps_lock);
        return -1;
    }
    __sync_lock_release(&g_sc_maps_lock);
    return mfd;
}

// F3 (launch82): reverse the maps rewrite for exactly one file —
// the guest's own SecNeo shell library. v88 extends the same
// mechanism to libdexjni.so (its stock open is the key read that
// ENOENTs per decrypt-finding). The CM stub extracts the
// synthetic stock path from the served maps and open()s it; no
// real file answers there (its own open of the guest copy would
// succeed — v61 control), so S2 fails and the loader's key read
// lands nothing (bss key slots all zero). When an openat targets
// that exact synthetic path, resolve it to the guest's real lib
// file: scan the real maps for the /lib/ line whose forward
// rewrite (sc_rewrite_fd_target) equals the requested path, and
// hand back its true pathname. CM-gated; any miss means "not
// ours" and callers keep the unchanged behavior.
bool sc_redirect_shell_lib(const char* path, char* out, int cap) {
    if (path == nullptr || cap < 2) return false;
    if (!sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity")) {
        return false;
    }
    // Cheap shape check before paying for a maps scan: the
    // synthetic lib path this guest's maps lines rewrite to.
    if (!sc_strstr(path, "/data/app/~~VmK8x2==/") ||
        (!sc_strstr(path, "/lib/arm64/libDexHelper.so") &&
         !sc_strstr(path, "/lib/arm64/libdexjni.so"))) {
        return false;
    }
    while (__sync_lock_test_and_set(&g_sc_maps_lock, 1)) {
    }
    static const char kSelfMaps[] = "/proc/self/maps";
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(kSelfMaps), 0, 0);
    if (fd < 0) {
        __sync_lock_release(&g_sc_maps_lock);
        return false;
    }
    long total = 0;
    while (total < kScMapsCap) {
        long n = nv_seccomp_svc(__NR_read, fd,
                                reinterpret_cast<long>(
                                    g_sc_maps_raw + total),
                                kScMapsCap - total, 0);
        if (n < 0) { total = -1; break; }
        if (n == 0) break;
        total += n;
    }
    nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
    bool hit = false;
    if (total > 0 && total < kScMapsCap) {
        long pos = 0;
        while (pos < total && !hit) {
            long eol = pos;
            while (eol < total && g_sc_maps_raw[eol] != '\n') eol++;
            if (eol < total) eol++;
            long ps = -1;
            for (long i = pos; i < eol; i++) {
                if (g_sc_maps_raw[i] == '/') { ps = i; break; }
            }
            if (ps >= 0) {
                long path_len = eol - ps;
                if (path_len > 0 &&
                    g_sc_maps_raw[eol - 1] == '\n') path_len--;
                if (path_len > 0 && path_len < 500) {
                    char pbuf[512];
                    for (long i = 0; i < path_len; i++) {
                        pbuf[i] = g_sc_maps_raw[ps + i];
                    }
                    pbuf[path_len] = 0;
                    if (sc_strstr(pbuf, "/files/virtual/data/") &&
                        (sc_strstr(pbuf, "/lib/libDexHelper.so") ||
                         sc_strstr(pbuf, "/lib/libdexjni.so"))) {
                        char rw[512];
                        int rlen = sc_rewrite_fd_target(pbuf, rw,
                                                         500);
                        if (rlen > 0 && sc_streq(rw, path)) {
                            long n = path_len;
                            if (n >= cap) n = cap - 1;
                            for (long i = 0; i < n; i++) {
                                out[i] = pbuf[i];
                            }
                            out[n] = 0;
                            hit = true;
                        }
                    }
                }
            }
            pos = eol;
        }
    }
    __sync_lock_release(&g_sc_maps_lock);
    return hit;
}

// Lean mode (flag files/sc-lean): the handler is a pure passthrough
// — emulate via the trampoline and resume, with NO logging, NO
// serving, NO rewriting. Bisection tool for the trap path.
bool g_sc_lean = false;

void sc_handle(int sig, siginfo_t* info, void* uctx) {
    if (g_sc_lean && info->si_code == SYS_SECCOMP) {
        ucontext_t* uc = static_cast<ucontext_t*>(uctx);
        long r = nv_seccomp_svc(info->si_syscall,
                                uc->uc_mcontext.regs[0],
                                uc->uc_mcontext.regs[1],
                                uc->uc_mcontext.regs[2],
                                uc->uc_mcontext.regs[3]);
        uc->uc_mcontext.regs[0] = r;
        uc->uc_mcontext.pc =
            reinterpret_cast<uintptr_t>(info->si_call_addr) + 4;
        return;
    }
    // Debug probe: prove the handler runs and record what arrived,
    // before any branching. Bounded; written unconditionally so traps
    // on other threads cannot hide behind the reentrancy flag.
    if (g_sc_log_fd >= 0) {
        static volatile long probe_count = 0;
        if (probe_count < 100000) {
            probe_count++;
            char pb[160];
            int plen = 0;
            const int pcap = static_cast<int>(sizeof(pb));
            sc_app(pb, plen, pcap, "H code=");
            sc_app_dec(pb, plen, pcap, info->si_code);
            sc_app(pb, plen, pcap, " nr=");
            sc_app_dec(pb, plen, pcap, info->si_syscall);
            sc_app(pb, plen, pcap, " pc=0x");
            sc_app_hex(pb, plen, pcap,
                       reinterpret_cast<uintptr_t>(info->si_call_addr));
            sc_app(pb, plen, pcap, "\n");
            pb[plen] = 0;
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(pb), plen, 0);
        }
    }
    if (info->si_code != SYS_SECCOMP || !sc_is_trapped_nr(info->si_syscall)) {
        // Foreign SIGSYS (e.g. a self-sent tgkill): mark it before chaining.
        if (g_sc_log_fd >= 0) {
            char xb[160];
            int xl = 0;
            const int xcap = static_cast<int>(sizeof(xb));
            sc_app(xb, xl, xcap, "X code=");
            sc_app_dec(xb, xl, xcap, info->si_code);
            sc_app(xb, xl, xcap, " nr=");
            sc_app_dec(xb, xl, xcap, info->si_syscall);
            sc_app(xb, xl, xcap, " pc=0x");
            sc_app_hex(xb, xl, xcap,
                       reinterpret_cast<uintptr_t>(info->si_call_addr));
            sc_app(xb, xl, xcap, "\n");
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(xb), xl, 0);
        }
        // Not one of ours: chain to the previous disposition.
        if ((g_sc_prev_action.sa_flags & SA_SIGINFO) && g_sc_prev_action.sa_sigaction) {
            g_sc_prev_action.sa_sigaction(sig, info, uctx);
            return;
        }
        if (g_sc_prev_action.sa_handler == SIG_IGN) return;
        if (g_sc_prev_action.sa_handler &&
            g_sc_prev_action.sa_handler != SIG_DFL) {
            g_sc_prev_action.sa_handler(sig);
            return;
        }
        sigaction(SIGSYS, &g_sc_prev_action, nullptr);
        raise(sig);
        return;
    }

    ucontext_t* uc = static_cast<ucontext_t*>(uctx);
    long nr = info->si_syscall;
    long a0 = uc->uc_mcontext.regs[0];
    long a1 = uc->uc_mcontext.regs[1];
    long a2 = uc->uc_mcontext.regs[2];
    long a3 = uc->uc_mcontext.regs[3];

    // Signal-channel syscalls: the only way to weaponize SIGSYS
    // against this filter (block it, reset its disposition, or send
    // it directly). Log every call; neutralize the SIGSYS cases.
    if (nr == 130 || nr == 131 || nr == 134 || nr == 135) {
        uintptr_t pc = reinterpret_cast<uintptr_t>(info->si_call_addr);
        const ScModule* mod = sc_find(pc);
        if (g_sc_log_fd >= 0) {
            static volatile long sig_logged = 0;
            if (sig_logged < 512) {
                sig_logged++;
                char sb[256];
                int sl = 0;
                const int scap = static_cast<int>(sizeof(sb));
                sc_app(sb, sl, scap, "S nr=");
                sc_app_dec(sb, sl, scap, nr);
                sc_app(sb, sl, scap, " a0=");
                sc_app_dec(sb, sl, scap, a0);
                sc_app(sb, sl, scap, " a1=0x");
                sc_app_hex(sb, sl, scap, static_cast<uintptr_t>(a1));
                if (nr == 135 && a1) {
                    sc_app(sb, sl, scap, " set=0x");
                    sc_app_hex(sb, sl, scap,
                               static_cast<uintptr_t>(
                                   *reinterpret_cast<unsigned long*>(a1)));
                }
                sc_app(sb, sl, scap, " a2=");
                sc_app_dec(sb, sl, scap, a2);
                sc_app(sb, sl, scap, " by=");
                sc_app(sb, sl, scap, mod ? mod->name : "?");
                sc_app(sb, sl, scap, "\n");
                sb[sl] = 0;
                nv_seccomp_svc(__NR_write, g_sc_log_fd,
                               reinterpret_cast<long>(sb), sl, 0);
            }
        }
        long ret = 0;
        if (nr == 135) {  // rt_sigprocmask
            if (a1 && (a0 == 0 || a0 == 2)) {  // BLOCK / SETMASK
                unsigned long m =
                    *reinterpret_cast<unsigned long*>(a1) &
                    ~(1UL << 30);
                // v65 mask guard (CM guest): also strip the
                // synchronous-fault signal bits (SEGV/BUS/ILL) from
                // the local copy, same rationale as the NOTIF path:
                // a fault under a blocked mask is force-killed
                // with no handler run and no tombstone.
                if (sc_streq(g_sc_guest_pkg,
                             "com.greenpoint.android.mc10086.activity")) {
                    m &= ~((1UL << 10) | (1UL << 6) | (1UL << 3));
                }
                ret = nv_seccomp_svc(nr, a0,
                                     reinterpret_cast<long>(&m), a2, a3);
            } else {
                ret = nv_seccomp_svc(nr, a0, a1, a2, a3);
            }
        } else if (nr == 134) {  // rt_sigaction
            if (a0 == 31 && a1 != 0) {
                // Refuse SIGSYS disposition changes; fake the old
                // action as this handler and report success.
                if (a2) {
                    unsigned long* o =
                        reinterpret_cast<unsigned long*>(a2);
                    o[0] = reinterpret_cast<unsigned long>(
                        reinterpret_cast<void*>(&sc_handle));
                    o[1] = 4;  // SA_SIGINFO
                    o[2] = 0;
                    o[3] = 0;
                }
                ret = 0;
            } else {
                ret = nv_seccomp_svc(nr, a0, a1, a2, a3);
            }
        } else {  // 130 tkill (sig in a1) / 131 tgkill (sig in a2)
            long sig_arg = (nr == 130) ? a1 : a2;
            if (sig_arg == 31) {
                ret = 0;  // swallowed: SIGSYS is never sent for them
            } else {
                ret = nv_seccomp_svc(nr, a0, a1, a2, a3);
            }
        }
        uc->uc_mcontext.regs[0] = ret;
        uc->uc_mcontext.pc =
            reinterpret_cast<uintptr_t>(info->si_call_addr) + 4;
        return;
    }

    char sc_path[168];
    sc_path[0] = 0;
    bool sc_have_path = false;
    NvTidSlot* sc_guard = nv_tid_acquire(g_sc_tid_slots);
    if (sc_guard) {
        // All trapped numbers carry the path pointer in arg1.
        char path[168];
        int plen = 0;
        const char* p = reinterpret_cast<const char*>(static_cast<uintptr_t>(a1));
        if (p) {
            while (plen < static_cast<int>(sizeof(path)) - 1 && p[plen]) {
                path[plen] = p[plen];
                plen++;
            }
        }
        path[plen] = 0;
        for (int i = 0; i <= plen; i++) sc_path[i] = path[i];
        sc_have_path = true;
        bool proc_path = false;
        for (int i = 0; i + 4 < plen; i++) {
            if (path[i] == '/' && path[i + 1] == 'p' && path[i + 2] == 'r' &&
                path[i + 3] == 'o' && path[i + 4] == 'c') {
                proc_path = true;
                break;
            }
        }
        uintptr_t pc = reinterpret_cast<uintptr_t>(info->si_call_addr);
        const ScModule* mod = sc_find(pc);
        bool shell_lib = mod && sc_streq(mod->name, "libDexHelper.so");
        if ((proc_path || shell_lib || mod == nullptr) && g_sc_logged < 4000) {
            g_sc_logged++;
            sc_write_diag(nr, mod, pc, path, a0);
        }
        // v83 (log-only, TRAP seat, same rule as the NOTIF seat):
        // signal-handler safe — sc_app + svc write only, no libc.
        // No behaviour change; the call is emulated below as usual.
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            sc_is_v83_open_path(path) && g_sc_log_fd >= 0) {
            static volatile long v83_trap_logged = 0;
            if (v83_trap_logged < 512) {
                v83_trap_logged++;
                char vb[512];
                int vl = 0;
                const int vcap = static_cast<int>(sizeof(vb));
                sc_app(vb, vl, vcap, "V83 OPEN nr=");
                sc_app_dec(vb, vl, vcap, nr);
                sc_app(vb, vl, vcap, " tid=");
                sc_app_dec(vb, vl, vcap,
                           nv_seccomp_svc(__NR_gettid, 0, 0, 0, 0));
                sc_app(vb, vl, vcap, " by=");
                if (mod) {
                    sc_app(vb, vl, vcap, mod->name);
                    sc_app(vb, vl, vcap, "+0x");
                    sc_app_hex(vb, vl, vcap, pc - mod->lo);
                } else {
                    sc_app(vb, vl, vcap, "?@0x");
                    sc_app_hex(vb, vl, vcap, pc);
                }
                sc_app(vb, vl, vcap, " dirfd=");
                sc_app_dec(vb, vl, vcap, a0);
                sc_app(vb, vl, vcap, " path=");
                sc_app(vb, vl, vcap, path);
                sc_app(vb, vl, vcap, "\n");
                vb[vl] = 0;
                nv_seccomp_svc(__NR_write, g_sc_log_fd,
                               reinterpret_cast<long>(vb), vl, 0);
            }
        }
        // v85 (log-only, TRAP seat, same rule as the NOTIF seat):
        // every CM open request. See the NOTIF-seat comment for
        // why the predicate is all-openat, not module==loader.
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity") &&
            g_sc_log_fd >= 0) {
            static volatile long v85_trap_logged = 0;
            if (v85_trap_logged < 16384) {
                v85_trap_logged++;
                char vb[512];
                int vl = 0;
                const int vcap = static_cast<int>(sizeof(vb));
                sc_app(vb, vl, vcap, "V85 OPEN nr=");
                sc_app_dec(vb, vl, vcap, nr);
                sc_app(vb, vl, vcap, " tid=");
                sc_app_dec(vb, vl, vcap,
                           nv_seccomp_svc(__NR_gettid, 0, 0, 0, 0));
                sc_app(vb, vl, vcap, " by=");
                if (mod) {
                    sc_app(vb, vl, vcap, mod->name);
                    sc_app(vb, vl, vcap, "+0x");
                    sc_app_hex(vb, vl, vcap, pc - mod->lo);
                } else {
                    sc_app(vb, vl, vcap, "?@0x");
                    sc_app_hex(vb, vl, vcap, pc);
                }
                sc_app(vb, vl, vcap, " dirfd=");
                sc_app_dec(vb, vl, vcap, a0);
                sc_app(vb, vl, vcap, " path=");
                sc_app(vb, vl, vcap, path);
                sc_app(vb, vl, vcap, "\n");
                vb[vl] = 0;
                nv_seccomp_svc(__NR_write, g_sc_log_fd,
                               reinterpret_cast<long>(vb), vl, 0);
            }
        }
        nv_tid_release(sc_guard);
    }

    if (g_sc_log_fd >= 0) {
        char eb[8];
        int el = 0;
        sc_app(eb, el, 8, "E\n");
        nv_seccomp_svc(__NR_write, g_sc_log_fd,
                       reinterpret_cast<long>(eb), el, 0);
    }
    // Phase 1b: direct-svc readers of /proc maps get the rewritten
    // view via a memfd, exactly like the GOT layer serves libc readers.
    long ret = -1;
    bool served_maps = false;
    if (sc_have_path && (nr == __NR_openat || nr == __NR_openat2) &&
        sc_path_is_maps(sc_path)) {
        long oflags = -1;
        if (nr == __NR_openat) {
            oflags = a2;
        } else if (a2) {
            oflags = static_cast<long>(
                *reinterpret_cast<uint64_t*>(a2));  // open_how.flags
        }
        if (oflags >= 0) {
            long mfd = sc_serve_maps(oflags);
            if (mfd >= 0) {
                ret = mfd;
                served_maps = true;
                if (g_sc_log_fd >= 0) {
                    char mb[8];
                    int ml = 0;
                    sc_app(mb, ml, 8, "M\n");
                    nv_seccomp_svc(__NR_write, g_sc_log_fd,
                                   reinterpret_cast<long>(mb), ml, 0);
                }
            }
        }
    }
    // v82 (B2, TRAP seat): same refusal as the NOTIF branch —
    // the CM guest's own apk copy may not be unlinked; answer
    // -EACCES, exactly what a stock install returns.
    if (nr == __NR_unlinkat && sc_have_path &&
        sc_is_own_apk_path(sc_path)) {
        if (g_sc_log_fd >= 0) {
            char ub[320];
            int ul = 0;
            const int ucap = static_cast<int>(sizeof(ub));
            sc_app(ub, ul, ucap, "V82 BLOCK unlinkat path=");
            sc_app(ub, ul, ucap, sc_path);
            sc_app(ub, ul, ucap, " -> -EACCES\n");
            ub[ul] = 0;
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(ub), ul, 0);
        }
        uc->uc_mcontext.regs[0] = -13;  // -EACCES
        uc->uc_mcontext.pc =
            reinterpret_cast<uintptr_t>(info->si_call_addr) + 4;
        return;
    }
    // v84 (launch109, TRAP seat): same refusal for the CM guest's
    // instance lib dir — a stock install cannot unlink /data/app
    // lib files, so answer -EACCES there too.
    if (nr == __NR_unlinkat && sc_have_path &&
        sc_is_v84_lib_path(sc_path)) {
        if (g_sc_log_fd >= 0) {
            char ub[320];
            int ul = 0;
            const int ucap = static_cast<int>(sizeof(ub));
            sc_app(ub, ul, ucap, "V84 BLOCK unlinkat path=");
            sc_app(ub, ul, ucap, sc_path);
            sc_app(ub, ul, ucap, " -> -EACCES\n");
            ub[ul] = 0;
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(ub), ul, 0);
        }
        uc->uc_mcontext.regs[0] = -13;  // -EACCES
        uc->uc_mcontext.pc =
            reinterpret_cast<uintptr_t>(info->si_call_addr) + 4;
        return;
    }
    if (!served_maps) {
        // F3 (launch82): the CM shell stub open()s the synthetic
        // stock path it extracted from the served maps; resolve it
        // back to the guest's real lib file and emulate with the
        // substituted path (arg1 in both openat and openat2).
        char rpath[256];
        if (sc_have_path &&
            (nr == __NR_openat || nr == __NR_openat2) &&
            sc_redirect_shell_lib(sc_path, rpath, sizeof(rpath))) {
            ret = nv_seccomp_svc(nr, a0,
                                 reinterpret_cast<long>(rpath),
                                 a2, a3);
        } else {
            // Emulate the call unchanged through the trampoline
            // and resume just past the svc instruction.
            ret = nv_seccomp_svc(nr, a0, a1, a2, a3);
        }
    }
    if (g_sc_log_fd >= 0) {
        char rb[8];
        int rl = 0;
        sc_app(rb, rl, 8, "R\n");
        nv_seccomp_svc(__NR_write, g_sc_log_fd,
                       reinterpret_cast<long>(rb), rl, 0);
    }
    // Phase 1a: fd symlink targets served to direct-svc callers must
    // be rewritten exactly like the GOT layer rewrites them for libc
    // callers — the raw targets betray the virtual layout.
    if (nr == __NR_readlinkat && ret > 0) {
        char* buf = reinterpret_cast<char*>(a2);
        long bufsz = a3;
        if (buf && bufsz > 1 && ret <= bufsz && ret < 500) {
            char orig[512];
            long n = ret;
            for (long i = 0; i < n; i++) orig[i] = buf[i];
            orig[n] = 0;
            char rw[512];
            int rlen = sc_rewrite_fd_target(orig, rw, 500);
            if (rlen > 0 && rlen < bufsz) {
                for (int i = 0; i < rlen; i++) buf[i] = rw[i];
                ret = rlen;
            }
        }
    }
    uc->uc_mcontext.regs[0] = ret;
    uc->uc_mcontext.pc = reinterpret_cast<uintptr_t>(info->si_call_addr) + 4;
}

}  // namespace

#endif  // __aarch64__

volatile sig_atomic_t g_sc_armed = 0;

// sc_arm() may be reached more than once while guest bootstrap is replayed.
// Publish the armed bit only after installing the filter, so serialize the
// whole sequence to prevent two USER_NOTIF listeners racing to install.
static std::mutex g_sc_arm_mutex;

static void sc_refresh_modules() {
#if defined(__aarch64__)
    if (!g_sc_armed) return;
    g_sc_module_count = 0;
    dl_iterate_phdr(sc_phdr_cb, nullptr);
#endif
}

namespace {

// Control-experiment switch, set in sc_arm when the flag file
bool g_sc_maps_real = false;

// files/sc-empty-filter exists: install the filter with impossible
// syscall numbers so NOTHING traps. Separates "a second filter
// exists" (Seccomp_filters=2) effects from trap-handling effects.
bool g_sc_empty_filter = false;

// Per-syscall trap mask (flag files/sc-trapmask, two hex chars):
// bit0 openat, bit1 openat2, bit2 readlinkat, bit3 faccessat,
// bit4 faccessat2, bit5 newfstatat, bit6 unlinkat (v82). Masked-out
// numbers are replaced with impossible ones, like the empty-filter
// control.
unsigned g_sc_trap_mask = 0x7F;

// Installs the supervision filter. In notif mode the outcome is
// SECCOMP_RET_USER_NOTIF and the return value is the listener fd
// (>= 0); in trap mode the outcome is SECCOMP_RET_TRAP and the
// return value is 0. Returns -1 on failure.
//
// v18 rationale: RET_TRAP delivers a SIGSYS, and any thread that
// issues a trapped syscall while SIGSYS is transiently blocked
// (bionic thread start, signal plumbing) is force-killed by the
// kernel with the handler never running — this both caused false
// deaths and made the real killer invisible. USER_NOTIF generates
// no signal at all: a supervisor thread answers each call.
// 安装已构造好的 seccomp 程序（四个 sc_install_filter_ex* 共用）。
// ver 只用于日志区分版本：NULL/"" = 旧格式（v72），"v89"/"v91"/"v92" = 带版本标签。
// 返回：notif 模式 → listener fd（>=0）或 -1；trap 模式 → 0 或 -1。
static long sc_install_prog(const struct sock_filter* f, size_t n,
                            bool notif, bool tsync, const char* ver) {
    char paren[16] = "";   // " (v89)"
    char inline_sfx[16] = "";  // "v89, "
    if (ver != nullptr && ver[0] != '\0') {
        snprintf(paren, sizeof(paren), " (%s)", ver);
        snprintf(inline_sfx, sizeof(inline_sfx), "%s, ", ver);
    }

    struct sock_fprog prog;
    prog.len = static_cast<unsigned short>(n);
    prog.filter = const_cast<struct sock_filter*>(f);

    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (notif) {
        unsigned flags = SECCOMP_FILTER_FLAG_NEW_LISTENER;
        if (tsync) flags |= SECCOMP_FILTER_FLAG_TSYNC;
        long fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
        if (fd >= 0) {
            LOGI("seccomp-diag: USER_NOTIF filter installed%s, listener=%ld flags=0x%x",
                 paren, fd, flags);
            return fd;
        }
        LOGE("seccomp-diag: USER_NOTIF install FAILED%s (errno=%d flags=0x%x)",
             paren, errno, flags);
        return -1;
    }
    long rc = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                      SECCOMP_FILTER_FLAG_TSYNC, &prog);
    if (rc == 0) {
        LOGI("seccomp-diag: filter installed (%sTSYNC)", inline_sfx);
        return 0;
    }
    int e1 = errno;
    rc = prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
    if (rc == 0) {
        LOGI("seccomp-diag: filter installed (%sprctl, single thread + inheritors)",
             inline_sfx);
        return 0;
    }
    LOGE("seccomp-diag: filter install FAILED%s (seccomp errno=%d, prctl errno=%d)",
         paren, e1, errno);
    return -1;
}

long sc_install_filter_ex(bool notif, bool with_signals = true,
                          bool tsync = true) {
#if !defined(__aarch64__)
    (void)notif;
    (void)with_signals;
    (void)tsync;
    return -1;
#else
    const unsigned s_kill = with_signals ? 129 : 0x3FFFFF10u;
    const unsigned s_tkill = with_signals ? 130 : 0x3FFFFF11u;
    const unsigned s_tgkill = with_signals ? 131 : 0x3FFFFF12u;
    const unsigned s_sigaction = with_signals ? 134 : 0x3FFFFF13u;
    const unsigned s_sigprocmask = with_signals ? 135 : 0x3FFFFF14u;
    const unsigned s_tgsigqueue = with_signals ? 297 : 0x3FFFFF15u;
    const unsigned s_pidfd = with_signals ? 424 : 0x3FFFFF16u;
    // v69: rt_sigreturn joins the dispatch in NOTIF mode only (in
    // TRAP mode trapping it would break the handler's own return).
    const unsigned s_sigreturn = (notif && with_signals)
        ? 139 : 0x3FFFFF17u;
    const unsigned t_openat = (g_sc_trap_mask & 0x01) ? __NR_openat : 0x3FFFFF00u;
    const unsigned t_openat2 = (g_sc_trap_mask & 0x02) ? __NR_openat2 : 0x3FFFFF01u;
    const unsigned t_readlinkat = (g_sc_trap_mask & 0x04) ? __NR_readlinkat : 0x3FFFFF02u;
    const unsigned t_faccessat = (g_sc_trap_mask & 0x08) ? __NR_faccessat : 0x3FFFFF03u;
    const unsigned t_faccessat2 = (g_sc_trap_mask & 0x10) ? __NR_faccessat2 : 0x3FFFFF04u;
    const unsigned t_newfstatat = (g_sc_trap_mask & 0x20) ? __NR_newfstatat : 0x3FFFFF05u;
    const unsigned t_unlinkat = (g_sc_trap_mask & 0x40) ? __NR_unlinkat : 0x3FFFFF06u;
    uintptr_t svc = reinterpret_cast<uintptr_t>(&nv_seccomp_svc_point);
    uint32_t lo = static_cast<uint32_t>(svc & 0xffffffffu);
    uint32_t hi = static_cast<uint32_t>(svc >> 32);
    const unsigned kOutcome = notif ? SECCOMP_RET_USER_NOTIF
                                    : SECCOMP_RET_TRAP;
    // Layout (26 insns): arch check -> nr dispatch (15 numbers,
    // indices 3..17) -> trampoline-IP check (19..23) -> OUTCOME
    // (24) / ALLOW (25). Signal-channel numbers are always in the
    // dispatch: under NOTIF they can be watched and neutralized
    // without any signal ever being generated. v82: unlinkat joins
    // the dispatch (index 9) so the supervisor can refuse deletion
    // of the guest's own apk copy (see V82 branch in sc_serve_notif).
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 23),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat, 15, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat2, 14, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_readlinkat, 13, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat, 12, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat2, 11, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_newfstatat, 10, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_unlinkat, 9, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_kill, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tkill, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgkill, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigaction, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigprocmask, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgsigqueue, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_pidfd, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigreturn, 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 3),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo + 8, 2, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    return sc_install_prog(f, sizeof(f) / sizeof(f[0]), notif, tsync, nullptr);
#endif
}

// v89 (diagnostic only, launch115): USER_NOTIF filter variant that also
// traps mmap/mprotect/memfd_create. Same dispatch skeleton as
// sc_install_filter_ex, extended and re-laid-out; the old builder is
// untouched, so without the files/sc-mmap-syscall flag the installed
// filter is byte-identical to v88. Only ever installed in NOTIF mode
// (sc_arm never calls this for the TRAP fallback — v18: SIGSYS on hot
// syscalls can force-kill threads).
//
// Layout (39 insns):
//   0..1   arch check (non-aarch64 -> ALLOW)
//   2      load nr
//   3..20  nr dispatch, 18 numbers, every match lands at 22
//   21     JA -> ALLOW (no nr matched)
//   22..26 trampoline-IP check: trampoline range -> ALLOW (38),
//          anything else -> second dispatch (27)
//   27..29 second dispatch: mmap -> arg check (31), mprotect -> arg
//          check (34), anything else (incl. memfd_create) -> OUTCOME (30)
//   31..33 mmap arg check: args[2] prot & PROT_EXEC ? OUTCOME (37) : ALLOW
//   34..36 mprotect arg check: same
//   37     RET OUTCOME
//   38     RET ALLOW
// Jump targets were recomputed by hand and verified by a Python BPF
// simulation over the full decision matrix (see launch115 notes).
// The program can only return NOTIF or ALLOW, never KILL, so a
// miscounted offset degrades to mis-notification, not process death.
long sc_install_filter_ex_v89(bool notif, bool with_signals = true,
                              bool tsync = true) {
#if !defined(__aarch64__)
    (void)notif;
    (void)with_signals;
    (void)tsync;
    return -1;
#else
    const unsigned s_kill = with_signals ? 129 : 0x3FFFFF10u;
    const unsigned s_tkill = with_signals ? 130 : 0x3FFFFF11u;
    const unsigned s_tgkill = with_signals ? 131 : 0x3FFFFF12u;
    const unsigned s_sigaction = with_signals ? 134 : 0x3FFFFF13u;
    const unsigned s_sigprocmask = with_signals ? 135 : 0x3FFFFF14u;
    const unsigned s_tgsigqueue = with_signals ? 297 : 0x3FFFFF15u;
    const unsigned s_pidfd = with_signals ? 424 : 0x3FFFFF16u;
    // v69: rt_sigreturn joins the dispatch in NOTIF mode only (in
    // TRAP mode trapping it would break the handler's own return).
    const unsigned s_sigreturn = (notif && with_signals)
        ? 139 : 0x3FFFFF17u;
    const unsigned t_openat = (g_sc_trap_mask & 0x01) ? __NR_openat : 0x3FFFFF00u;
    const unsigned t_openat2 = (g_sc_trap_mask & 0x02) ? __NR_openat2 : 0x3FFFFF01u;
    const unsigned t_readlinkat = (g_sc_trap_mask & 0x04) ? __NR_readlinkat : 0x3FFFFF02u;
    const unsigned t_faccessat = (g_sc_trap_mask & 0x08) ? __NR_faccessat : 0x3FFFFF03u;
    const unsigned t_faccessat2 = (g_sc_trap_mask & 0x10) ? __NR_faccessat2 : 0x3FFFFF04u;
    const unsigned t_newfstatat = (g_sc_trap_mask & 0x20) ? __NR_newfstatat : 0x3FFFFF05u;
    const unsigned t_unlinkat = (g_sc_trap_mask & 0x40) ? __NR_unlinkat : 0x3FFFFF06u;
    // v89: not mask-gated — this builder is only called when the
    // files/sc-mmap-syscall flag exists. aarch64 numbers from the
    // kernel headers: mmap 222, mprotect 226 (NOT 134 — that is
    // rt_sigaction), memfd_create 279. Use the macros, never literals.
    const unsigned t_mmap = __NR_mmap;
    const unsigned t_mprotect = __NR_mprotect;
    const unsigned t_memfd_create = __NR_memfd_create;
    uintptr_t svc = reinterpret_cast<uintptr_t>(&nv_seccomp_svc_point);
    uint32_t lo = static_cast<uint32_t>(svc & 0xffffffffu);
    uint32_t hi = static_cast<uint32_t>(svc >> 32);
    const unsigned kOutcome = notif ? SECCOMP_RET_USER_NOTIF
                                    : SECCOMP_RET_TRAP;
    const unsigned kProtExec = 0x4;  // PROT_EXEC
    const unsigned kArgsProt =
        offsetof(struct seccomp_data, args) + 2 * sizeof(__u64);
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 36),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat, 18, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat2, 17, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_readlinkat, 16, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat, 15, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat2, 14, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_newfstatat, 13, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_unlinkat, 12, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_kill, 11, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tkill, 10, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgkill, 9, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigaction, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigprocmask, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgsigqueue, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_pidfd, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigreturn, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mmap, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mprotect, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_memfd_create, 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA, 16),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 3),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo + 8, 2, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 11, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mmap, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mprotect, 4, 0),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsProt),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, kProtExec),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsProt),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, kProtExec),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    return sc_install_prog(f, sizeof(f) / sizeof(f[0]), notif, tsync, "v89");
#endif
}
// v91 (diagnostic only, launch117): USER_NOTIF filter variant that
// traps the base mask set plus pread64 with a BPF count pre-filter
// (count 20 or 64 only: pread is hot, an unfiltered trap would
// stall the guest). Same dispatch skeleton as sc_install_filter_ex,
// re-laid-out; the old builders are untouched, so without the
// files/sc-v91-probe flag the installed filter is byte-identical to
// v88/v89. When both sc-v91-probe and sc-mmap-syscall exist, v91
// wins and the v89 mmap set is NOT installed: the v89 window gate
// (DexHelper patch pass) is blind to the DexHelper INIT window
// anyway, so merging would add jump math and noise for no new
// answer; the v91 snapshot replaces it. Only ever installed in
// NOTIF mode (same reason as v89: SIGSYS on hot syscalls can
// force-kill threads).
//
// Layout (33 insns):
//   0..1   arch check (non-aarch64 -> ALLOW)
//   2      load nr
//   3..18  nr dispatch, 16 numbers, every match lands at 20
//   19     JA -> ALLOW (no nr matched)
//   20..24 trampoline-IP check: trampoline range -> ALLOW (32),
//          anything else -> second dispatch (25)
//   25..26 second dispatch: pread64 -> count check (28),
//          anything else -> OUTCOME (27)
//   28..30 count check: args[2] == 0x14 -> OUTCOME (31),
//          == 0x40 -> OUTCOME (31), else ALLOW (32)
//   31     RET OUTCOME
//   32     RET ALLOW
// Jump targets were recomputed by hand and verified by a Python BPF
// simulation over the full decision matrix (see launch117 notes).
// The program can only return NOTIF or ALLOW, never KILL, so a
// miscounted offset degrades to mis-notification, not process death.
long sc_install_filter_ex_v91(bool notif, bool with_signals = true,
                              bool tsync = true) {
#if !defined(__aarch64__)
    (void)notif;
    (void)with_signals;
    (void)tsync;
    return -1;
#else
    const unsigned s_kill = with_signals ? 129 : 0x3FFFFF10u;
    const unsigned s_tkill = with_signals ? 130 : 0x3FFFFF11u;
    const unsigned s_tgkill = with_signals ? 131 : 0x3FFFFF12u;
    const unsigned s_sigaction = with_signals ? 134 : 0x3FFFFF13u;
    const unsigned s_sigprocmask = with_signals ? 135 : 0x3FFFFF14u;
    const unsigned s_tgsigqueue = with_signals ? 297 : 0x3FFFFF15u;
    const unsigned s_pidfd = with_signals ? 424 : 0x3FFFFF16u;
    // v69: rt_sigreturn joins the dispatch in NOTIF mode only (in
    // TRAP mode trapping it would break the handler's own return).
    const unsigned s_sigreturn = (notif && with_signals)
        ? 139 : 0x3FFFFF17u;
    const unsigned t_openat = (g_sc_trap_mask & 0x01) ? __NR_openat : 0x3FFFFF00u;
    const unsigned t_openat2 = (g_sc_trap_mask & 0x02) ? __NR_openat2 : 0x3FFFFF01u;
    const unsigned t_readlinkat = (g_sc_trap_mask & 0x04) ? __NR_readlinkat : 0x3FFFFF02u;
    const unsigned t_faccessat = (g_sc_trap_mask & 0x08) ? __NR_faccessat : 0x3FFFFF03u;
    const unsigned t_faccessat2 = (g_sc_trap_mask & 0x10) ? __NR_faccessat2 : 0x3FFFFF04u;
    const unsigned t_newfstatat = (g_sc_trap_mask & 0x20) ? __NR_newfstatat : 0x3FFFFF05u;
    const unsigned t_unlinkat = (g_sc_trap_mask & 0x40) ? __NR_unlinkat : 0x3FFFFF06u;
    // v91: not mask-gated — this builder is only called when the
    // files/sc-v91-probe flag exists. aarch64 number from the
    // kernel headers: pread64 67. Use the macro, never literals.
    const unsigned t_pread64 = __NR_pread64;
    uintptr_t svc = reinterpret_cast<uintptr_t>(&nv_seccomp_svc_point);
    uint32_t lo = static_cast<uint32_t>(svc & 0xffffffffu);
    uint32_t hi = static_cast<uint32_t>(svc >> 32);
    const unsigned kOutcome = notif ? SECCOMP_RET_USER_NOTIF
                                    : SECCOMP_RET_TRAP;
    // pread count is args[2], same offset as the v89 prot check.
    const unsigned kArgsCount =
        offsetof(struct seccomp_data, args) + 2 * sizeof(__u64);
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 30),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat, 16, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat2, 15, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_readlinkat, 14, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat, 13, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat2, 12, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_newfstatat, 11, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_unlinkat, 10, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_kill, 9, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tkill, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgkill, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigaction, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigprocmask, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgsigqueue, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_pidfd, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigreturn, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_pread64, 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA, 12),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 3),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo + 8, 2, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 7, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_pread64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsCount),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x14, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x40, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    return sc_install_prog(f, sizeof(f) / sizeof(f[0]), notif, tsync, "v91");
#endif
}

// v92 (launch118): combined pread and executable-mapping witness.
long sc_install_filter_ex_v92(bool notif, bool with_signals = true,
                              bool tsync = true) {
#if !defined(__aarch64__)
    (void)notif; (void)with_signals; (void)tsync;
    return -1;
#else
    // 哨兵值（"永不命中"的 nr）四版统一为 0x3FFFFFxx：aarch64 最大 syscall 号约 452，
    // 0x3FFFFF00 = 1073741568 远大于它。v92 原用 0x3FFFF2xx，无语义差异，2026-12-03 统一。
    const unsigned s_kill = with_signals ? 129 : 0x3FFFFF10u;
    const unsigned s_tkill = with_signals ? 130 : 0x3FFFFF11u;
    const unsigned s_tgkill = with_signals ? 131 : 0x3FFFFF12u;
    const unsigned s_sigaction = with_signals ? 134 : 0x3FFFFF13u;
    const unsigned s_sigprocmask = with_signals ? 135 : 0x3FFFFF14u;
    const unsigned s_tgsigqueue = with_signals ? 297 : 0x3FFFFF15u;
    const unsigned s_pidfd = with_signals ? 424 : 0x3FFFFF16u;
    const unsigned s_sigreturn = (notif && with_signals) ? 139 : 0x3FFFFF17u;
    const unsigned t_openat = (g_sc_trap_mask & 0x01) ? __NR_openat : 0x3FFFFF00u;
    const unsigned t_openat2 = (g_sc_trap_mask & 0x02) ? __NR_openat2 : 0x3FFFFF01u;
    const unsigned t_readlinkat = (g_sc_trap_mask & 0x04) ? __NR_readlinkat : 0x3FFFFF02u;
    const unsigned t_faccessat = (g_sc_trap_mask & 0x08) ? __NR_faccessat : 0x3FFFFF03u;
    const unsigned t_faccessat2 = (g_sc_trap_mask & 0x10) ? __NR_faccessat2 : 0x3FFFFF04u;
    const unsigned t_newfstatat = (g_sc_trap_mask & 0x20) ? __NR_newfstatat : 0x3FFFFF05u;
    const unsigned t_unlinkat = (g_sc_trap_mask & 0x40) ? __NR_unlinkat : 0x3FFFFF06u;
    const unsigned t_pread64 = __NR_pread64;
    const unsigned t_mmap = __NR_mmap;
    const unsigned t_mprotect = __NR_mprotect;
    const unsigned t_memfd_create = __NR_memfd_create;
    uintptr_t svc = reinterpret_cast<uintptr_t>(&nv_seccomp_svc_point);
    uint32_t lo = static_cast<uint32_t>(svc & 0xffffffffu);
    uint32_t hi = static_cast<uint32_t>(svc >> 32);
    const unsigned kOutcome = notif ? SECCOMP_RET_USER_NOTIF : SECCOMP_RET_TRAP;
    const unsigned kArgsProt = offsetof(struct seccomp_data, args) + 2 * sizeof(__u64);
    const unsigned kArgsCount = kArgsProt;
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 42),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat, 19, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_openat2, 18, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_readlinkat, 17, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat, 16, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_faccessat2, 15, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_newfstatat, 14, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_unlinkat, 13, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_kill, 12, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tkill, 11, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgkill, 10, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigaction, 9, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigprocmask, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_tgsigqueue, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_pidfd, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, s_sigreturn, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_pread64, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mmap, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mprotect, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_memfd_create, 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA, 21),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo, 0, 3),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo + 8, 2, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, hi, 16, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mmap, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_mprotect, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, t_pread64, 7, 0),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsProt),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, PROT_EXEC),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 8, 7),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsProt),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, PROT_EXEC),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 5, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgsCount),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x14, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x40, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, kOutcome),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    return sc_install_prog(f, sizeof(f) / sizeof(f[0]), notif, tsync, "v92");
#endif
}
// used inside the SIGSYS handler (no allocation, no libc calls).
// Returns the rewritten length, or -1 when no rewrite applies.
#if defined(__aarch64__)
int sc_rewrite_fd_target(const char* in, char* out, int cap) {
    if (g_sc_guest_pkg[0] == 0) return -1;
    char core[512];
    int clen = 0;
    while (in[clen] && clen < 500) { core[clen] = in[clen]; clen++; }
    core[clen] = 0;
    bool deleted = false;
    // 长度来自 core/path_spoof.h 的常量：历史上这里手写成 11（实际 10 字符），剥离永不生效。
    constexpr int kDel = static_cast<int>(nextvm::spoof::kDeletedSuffixLen);
    if (clen >= kDel && sc_streq(core + clen - kDel, nextvm::spoof::kDeletedSuffix)) {
        core[clen - kDel] = 0;
        clen -= kDel;
        deleted = true;
    }
    int olen = 0;
    auto emit = [&](const char* s) {
        while (*s && olen < cap - 12) out[olen++] = *s++;
    };
    auto emit_synth_apk = [&]() {
        emit("/data/app/~~VmK8x2==/");
        emit(g_sc_guest_pkg);
        emit("-VmK8x2==/base.apk");
    };
    const char* apks_marker = sc_strstr(core, "/files/virtual/apks/");
    const char* data_marker = sc_strstr(core, "/files/virtual/data/");
    if (apks_marker && clen >= 4 && sc_streq(core + clen - 4, ".apk")) {
        const char* fname = core + clen;
        while (fname > core && fname[-1] != '/') fname--;
        const char* usplit = sc_strstr(fname, "_split_");
        const char* split = usplit ? sc_strstr(fname, "split_") : nullptr;
        if (split) {
            emit("/data/app/~~VmK8x2==/");
            emit(g_sc_guest_pkg);
            emit("-VmK8x2==/");
            emit(split);
        } else {
            emit_synth_apk();
        }
    } else if (data_marker) {
        const char* rest = data_marker + 20;  // strlen("/files/virtual/data/")
        while (*rest && *rest != '/') rest++;
        if (*rest == '/') rest++;
        if (!*rest) return -1;
        if (rest[0] == 'l' && rest[1] == 'i' && rest[2] == 'b' && rest[3] == '/') {
            const char* b = rest + 4;
            const char* p = b;
            while (*p) { if (*p == '/') b = p + 1; p++; }
            emit("/data/app/~~VmK8x2==/");
            emit(g_sc_guest_pkg);
            emit("-VmK8x2==/lib/arm64/");
            emit(b);
        } else {
            emit("/data/data/");
            emit(g_sc_guest_pkg);
            emit("/");
            emit(rest);
        }
    } else if (sc_strstr(core, "nextvm")) {
        emit_synth_apk();
    } else {
        return -1;
    }
    if (deleted) emit(nextvm::spoof::kDeletedSuffix);
    out[olen] = 0;
    return olen;
}
#endif  // __aarch64__

#if defined(__aarch64__)
// Watchdog: sample the main thread's real signal masks and seccomp
// filter count from /proc/self/status, read raw through the
// trampoline (bypasses both the filter and the GOT spoof). Logs a WD
// line whenever the SIGSYS bit of SigBlk/SigCgt or the filter count
// changes — distinguishes the shell resetting our SIGSYS disposition
// (SigCgt bit drops), blocking SIGSYS (SigBlk bit rises), or stacking
// its own seccomp filter (Seccomp_filters rises) before the fatal
// trap that never reaches our handler.
// Per-thread blocked-SIGSYS census: a fatal trap can only bypass
// the handler on a thread whose mask blocks SIGSYS persistently, so
// sample every thread's SigBlk bit 30 plus its comm. A tid is logged
// (WD2) when the bit is set in two consecutive polls — handler
// occupancy alone rarely spans two 5ms polls, so persistent sightings
// name the threads that would die on their next trapped syscall.
struct ScTidState {
    long tid;
    int blocked_streak;
    int logged;
};
ScTidState g_sc_tid_states[256];

void sc_watchdog_threads() {
    static const char kTask[] = "/proc/self/task";
    long dfd = nv_seccomp_svc(__NR_openat, -100,
                              reinterpret_cast<long>(kTask),
                              0200000 /*O_DIRECTORY*/, 0);
    if (dfd < 0) return;
    char dbuf[4096];
    long n = nv_seccomp_svc(61 /*getdents64*/, dfd,
                            reinterpret_cast<long>(dbuf),
                            sizeof(dbuf), 0);
    nv_seccomp_svc(__NR_close, dfd, 0, 0, 0);
    if (n <= 0) return;
    long self = nv_seccomp_svc(__NR_getpid, 0, 0, 0, 0);
    long off = 0;
    while (off < n) {
        // linux_dirent64: ino(8) off(8) reclen(2) type(1) name[]
        unsigned short reclen =
            static_cast<unsigned short>(dbuf[off + 16]) |
            (static_cast<unsigned short>(dbuf[off + 17]) << 8);
        if (reclen == 0) break;
        const char* name = dbuf + off + 19;
        long tid = 0;
        bool numeric = name[0] >= '0' && name[0] <= '9';
        if (numeric) {
            for (int i = 0; name[i] >= '0' && name[i] <= '9'; i++)
                tid = tid * 10 + (name[i] - '0');
        }
        off += reclen;
        if (!numeric || tid == 0 || tid == self) continue;
        char path[96];
        int pl = 0;
        const int pcap = static_cast<int>(sizeof(path));
        sc_app(path, pl, pcap, "/proc/self/task/");
        sc_app_dec(path, pl, pcap, tid);
        sc_app(path, pl, pcap, "/status");
        path[pl] = 0;
        long fd = nv_seccomp_svc(__NR_openat, -100,
                                 reinterpret_cast<long>(path), 0, 0);
        if (fd < 0) continue;
        char sbuf[3072];
        long sn = nv_seccomp_svc(__NR_read, fd,
                                 reinterpret_cast<long>(sbuf),
                                 sizeof(sbuf) - 1, 0);
        nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
        if (sn <= 0) continue;
        sbuf[sn] = 0;
        const char* bp = sc_strstr(sbuf, "SigBlk:");
        if (!bp) continue;
        bp += 7;
        while (*bp == '\t' || *bp == ' ') bp++;
        long v = 0;
        bool any = false;
        while ((*bp >= '0' && *bp <= '9') || (*bp >= 'a' && *bp <= 'f')) {
            v = v * 16 + (*bp <= '9' ? *bp - '0' : *bp - 'a' + 10);
            bp++;
            any = true;
        }
        if (!any) continue;
        int blocked = static_cast<int>((v >> 30) & 1);
        ScTidState* st = nullptr;
        for (int i = 0; i < 256; i++) {
            if (g_sc_tid_states[i].tid == tid) { st = &g_sc_tid_states[i]; break; }
            if (g_sc_tid_states[i].tid == 0) {
                g_sc_tid_states[i].tid = tid;
                st = &g_sc_tid_states[i];
                break;
            }
        }
        if (!st) continue;
        if (blocked) {
            st->blocked_streak++;
            if (st->blocked_streak >= 2 && !st->logged && g_sc_log_fd >= 0) {
                st->logged = 1;
                char comm[64];
                int cl = 0;
                const int ccap = static_cast<int>(sizeof(comm));
                sc_app(comm, cl, ccap, "/proc/self/task/");
                sc_app_dec(comm, cl, ccap, tid);
                sc_app(comm, cl, ccap, "/comm");
                comm[cl] = 0;
                char cname[64];
                cname[0] = 0;
                long cfd = nv_seccomp_svc(__NR_openat, -100,
                                          reinterpret_cast<long>(comm), 0, 0);
                if (cfd >= 0) {
                    long cn = nv_seccomp_svc(__NR_read, cfd,
                                              reinterpret_cast<long>(cname),
                                              sizeof(cname) - 1, 0);
                    nv_seccomp_svc(__NR_close, cfd, 0, 0, 0);
                    if (cn > 0) {
                        if (cname[cn - 1] == '\n') cn--;
                        cname[cn] = 0;
                    }
                }
                char line[192];
                int l = snprintf(line, sizeof(line),
                                 "WD2 tid=%ld comm=%s blk31=1 streak=%d\n",
                                 tid, cname, st->blocked_streak);
                if (l > 0) {
                    ssize_t u = write(g_sc_log_fd, line, l);
                    (void)u;
                }
            }
        } else {
            st->blocked_streak = 0;
        }
    }
}

void* sc_watchdog_main(void*) {
    char buf[4096];
    long prev_blk = -2, prev_cgt = -2, prev_filters = -2;
    static const char kStatus[] = "/proc/self/status";
    for (int iter = 0; iter < 4000 && g_sc_armed; iter++) {
        sc_watchdog_threads();
        long fd = nv_seccomp_svc(__NR_openat, -100,
                                 reinterpret_cast<long>(kStatus), 0, 0);
        if (fd >= 0) {
            long n = nv_seccomp_svc(__NR_read, fd,
                                     reinterpret_cast<long>(buf),
                                     sizeof(buf) - 1, 0);
            nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
            if (n > 0) {
                buf[n] = 0;
                auto hexfield = [&buf](const char* name) -> long {
                    const char* p = sc_strstr(buf, name);
                    if (!p) return -1;
                    p += strlen(name);
                    while (*p == '\t' || *p == ' ') p++;
                    long v = 0;
                    bool any = false;
                    while ((*p >= '0' && *p <= '9') ||
                           (*p >= 'a' && *p <= 'f')) {
                        v = v * 16 + (*p <= '9' ? *p - '0' : *p - 'a' + 10);
                        p++;
                        any = true;
                    }
                    return any ? v : -1;
                };
                long blk = hexfield("SigBlk:");
                long cgt = hexfield("SigCgt:");
                long filters = -1;
                const char* fp = sc_strstr(buf, "Seccomp_filters:");
                if (fp) {
                    fp += 16;
                    while (*fp == '\t' || *fp == ' ') fp++;
                    long v = 0;
                    bool any = false;
                    while (*fp >= '0' && *fp <= '9') {
                        v = v * 10 + (*fp - '0');
                        fp++;
                        any = true;
                    }
                    filters = any ? v : -1;
                }
                long blk31 = (blk >= 0) ? ((blk >> 30) & 1) : -1;
                long cgt31 = (cgt >= 0) ? ((cgt >> 30) & 1) : -1;
                if (blk31 != prev_blk || cgt31 != prev_cgt ||
                    filters != prev_filters) {
                    prev_blk = blk31;
                    prev_cgt = cgt31;
                    prev_filters = filters;
                    if (g_sc_log_fd >= 0) {
                        char line[160];
                        int l = snprintf(line, sizeof(line),
                                         "WD blk31=%ld cgt31=%ld filters=%ld iter=%d\n",
                                         blk31, cgt31, filters, iter);
                        if (l > 0) {
                            ssize_t u = write(g_sc_log_fd, line, l);
                            (void)u;
                        }
                    }
                }
            }
        }
        usleep(5000);
    }
    return nullptr;
}
#endif  // __aarch64__

// ---- USER_NOTIF supervisor (v18) ----
// In this mode no SIGSYS handler exists at all. The supervisor
// thread answers every trapped syscall through the listener fd, so
// a caller with SIGSYS blocked simply waits for the answer instead
// of being force-killed by the kernel, and signal-channel calls
// (kill/tkill/tgkill/sigaction/sigprocmask/...) can be watched and
// neutralized directly.
#if defined(__aarch64__)
int g_sc_listener_fd = -1;
volatile int g_sc_mode = 0;  // 0 pending, 1 notif, 2 trap, 3 off

// The NDK's <linux/seccomp.h> omits SECCOMP_IOCTL_NOTIF_SIZES and
// its sibling macros need <sys/ioctl.h> for _IOW/_IOWR; spell the
// numbers out with the header's struct types (stable UAPI).
#define SC_NOTIF_RECV _IOWR('!', 0, struct seccomp_notif)
#define SC_NOTIF_SEND _IOWR('!', 1, struct seccomp_notif_resp)
#define SC_NOTIF_ID_VALID _IOW('!', 2, uint64_t)
#define SC_NOTIF_ADDFD _IOW('!', 3, struct seccomp_notif_addfd)

void sc_slogf(const char* fmt, ...) {
    if (g_sc_log_fd < 0) return;
    char buf[640];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        ssize_t u = write(g_sc_log_fd, buf, n);
        (void)u;
    }
}

bool sc_tid_is_own_thread(long tid) {
    // Authoritative test: the Tgid in /proc/<tid>/status, read with
    // plain libc (the supervisor is unfiltered, so no trampoline is
    // needed). The earlier trampoline openat of /proc/self/task/<tid>
    // returned false for this process's own main thread in the
    // supervisor context (v23 misrouted its maps serve to ADDFD and
    // wedged it), so that mechanism is no longer trusted here.
    char p[64];
    snprintf(p, sizeof(p), "/proc/%ld/status", tid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return tid == static_cast<long>(getpid());
    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = 0;
    const char* t = strstr(buf, "Tgid:");
    if (!t) return false;
    long tg = strtol(t + 5, nullptr, 10);
    return tg == static_cast<long>(getpid());
}

// Copies a NUL-terminated string out of the notifying thread's
// address space: directly when it is one of our own threads, via
// /proc/<tid>/mem when it is a forked descendant.
int sc_copy_remote_str(long tid, unsigned long addr, char* out, int cap) {
    out[0] = 0;
    if (!addr) return 0;
    if (sc_tid_is_own_thread(tid)) {
        const char* p = reinterpret_cast<const char*>(
            static_cast<uintptr_t>(addr));
        int n = 0;
        while (n < cap - 1 && p[n]) {
            out[n] = p[n];
            n++;
        }
        out[n] = 0;
        return n;
    }
    char mp[64];
    int l = 0;
    const int mcap = static_cast<int>(sizeof(mp));
    sc_app(mp, l, mcap, "/proc/");
    sc_app_dec(mp, l, mcap, tid);
    sc_app(mp, l, mcap, "/mem");
    mp[l] = 0;
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(mp), 0, 0);
    if (fd >= 0) {
        int n = 0;
        while (n < cap - 1) {
            char c = 0;
            long r = nv_seccomp_svc(67 /*pread64*/, fd,
                                    reinterpret_cast<long>(&c), 1,
                                    static_cast<long>(addr) + n);
            if (r != 1 || c == 0) break;
            out[n++] = c;
        }
        out[n] = 0;
        nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
        if (n > 0) return n;
    }
    // Fallback: the descendant is a fork of this process and made
    // itself undumpable, so its memory is unreadable — but its
    // static strings (checklists, path tables) were written before
    // the fork and are byte-identical at the same address in our
    // own address space. Read them via /proc/self/mem (fails
    // cleanly on unmapped addresses instead of faulting).
    long sfd = nv_seccomp_svc(__NR_openat, -100,
                              reinterpret_cast<long>("/proc/self/mem"),
                              0, 0);
    if (sfd < 0) return 0;
    int n = 0;
    while (n < cap - 1) {
        char c = 0;
        long r = nv_seccomp_svc(67 /*pread64*/, sfd,
                                reinterpret_cast<long>(&c), 1,
                                static_cast<long>(addr) + n);
        if (r != 1 || c == 0) break;
        out[n++] = c;
    }
    out[n] = 0;
    nv_seccomp_svc(__NR_close, sfd, 0, 0, 0);
    return n;
}

// v70: forward declaration — the witness handler (defined with
// the SEGVW block below) whose address the nr-134 swallow hands
// back as the true current disposition.
static void segvw_handler(int sig, siginfo_t* si, void* uct);

// v69 helper: user SP of a thread frozen inside a syscall, from
// /proc/self/task/<tid>/syscall ("nr a0..a5 sp pc"; nr decimal,
// the rest hex). The supervisor reads it through the exempted svc
// trampoline. Returns 0 when unavailable or not inside nr 139.
static unsigned long sc_task_syscall_sp(unsigned tid) {
    char path[48];
    int n = 0;
    for (const char* p = "/proc/self/task/"; *p; p++) path[n++] = *p;
    char tmp[12];
    int tn = 0;
    unsigned t = tid;
    if (t == 0) tmp[tn++] = '0';
    while (t) { tmp[tn++] = static_cast<char>('0' + (t % 10)); t /= 10; }
    while (tn) path[n++] = tmp[--tn];
    for (const char* p = "/syscall"; *p; p++) path[n++] = *p;
    path[n] = 0;
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(path), 0, 0);
    if (fd < 0) return 0;
    char buf[256];
    long rd = nv_seccomp_svc(__NR_read, fd,
                              reinterpret_cast<long>(buf),
                              static_cast<long>(sizeof(buf) - 1), 0);
    nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
    if (rd <= 0) return 0;
    buf[rd] = 0;
    int tok = 0;
    unsigned long sp = 0;
    const char* p = buf;
    while (*p && tok < 8) {
        while (*p == ' ' || *p == '\n' || *p == '\t') p++;
        if (!*p) break;
        const char* s = p;
        while (*p && *p != ' ' && *p != '\n' && *p != '\t') p++;
        if (tok == 0) {
            long v = 0;
            for (const char* q = s; q < p; q++) {
                if (*q < '0' || *q > '9') return 0;
                v = v * 10 + (*q - '0');
            }
            if (v != 139) return 0;
        } else if (tok == 7) {
            unsigned long v = 0;
            const char* q = s;
            if (q + 1 < p && q[0] == '0' &&
                (q[1] == 'x' || q[1] == 'X')) q += 2;
            for (; q < p; q++) {
                v <<= 4;
                if (*q >= '0' && *q <= '9') v |=
                    static_cast<unsigned long>(*q - '0');
                else if (*q >= 'a' && *q <= 'f') v |=
                    static_cast<unsigned long>(*q - 'a' + 10);
                else if (*q >= 'A' && *q <= 'F') v |=
                    static_cast<unsigned long>(*q - 'A' + 10);
                else return 0;
            }
            sp = v;
        }
        tok++;
    }
    return sp;
}

// v69: validate the rt_sigframe at the tracee's SP and strip the
// fault-signal bits from its saved mask (uc_sigmask) in place.
// arm64 layout: siginfo(128B) then ucontext{flags@0, link@8,
// stack@16(24B), sigmask@40, reserved to 168, mcontext@168};
// mcontext.pc sits at frame+128+168+8+31*8+8 = frame+560.
// A bogus layout shows up as NS139 badframe lines (first 8) with
// the raw words, and nothing is written in that case.
static void sc_sigreturn_guard(unsigned tid) {
    unsigned long sp = sc_task_syscall_sp(tid);
    if (!sp) return;
    volatile unsigned long* f0 =
        reinterpret_cast<volatile unsigned long*>(sp);
    volatile unsigned long* mp =
        reinterpret_cast<volatile unsigned long*>(sp + 168);
    volatile unsigned long* pp =
        reinterpret_cast<volatile unsigned long*>(sp + 560);
    unsigned long w0 = *f0;
    unsigned long signo = w0 & 0xffffffffUL;
    unsigned long mask = *mp;
    unsigned long mpc = *pp;
    bool ok = signo >= 1 && signo <= 64 && mpc != 0 && (mpc & 3) == 0;
    const unsigned long kFaultBits =
        (1UL << 10) | (1UL << 6) | (1UL << 3);
    static volatile int bad_logged = 0;
    if (!ok) {
        if (bad_logged < 8) {
            bad_logged++;
            sc_slogf("NS139 badframe tid=%u sp=0x%lx w0=0x%lx "
                     "m168=0x%lx pc560=0x%lx\n",
                     tid, sp, w0, mask, mpc);
        }
        return;
    }
    if (mask & kFaultBits) {
        sc_slogf("NS139 frame strip tid=%u signo=%lu mask=0x%lx\n",
                 tid, signo, mask);
        *mp = mask & ~kFaultBits;
    }
}

// ------------------------------------------------------------------
// v91 (diagnostic only, launch117): fd -> loader-lib set + maps
// snapshot, used by sc_serve_notif. The set is recorded at NREDIR
// (key opens) and consulted at pread NOTIF; slots are single atomic
// words (fd in the low 32 bits, lib tag in bits 40..41). No count
// is needed: readers scan all 8 slots and an unwritten slot reads
// as 0, which never matches a real key fd (its tag decodes to 0 =
// no match). A single 64-bit atomic store is indivisible, so a
// reader either sees the whole record or nothing. Records precede
// lookups in guest time (a pread can only follow its own open's
// response), so no reader can observe a half-published record.
// Lib tags: 1 = DexHelper, 2 = dexjni.
static std::atomic<long long> g_v91_fd_slots[8];
static std::atomic<int> g_v91_fd_next{0};

static void sc_v91_record_fd(long fd, int lib) {
    int n = g_v91_fd_next.fetch_add(1, std::memory_order_relaxed);
    if (n >= 8) return;
    long long v = (static_cast<long long>(lib) << 40) |
                  (static_cast<unsigned>(fd) & 0xffffffffu);
    g_v91_fd_slots[n].store(v, std::memory_order_release);
}

static int sc_v91_lookup_fd(long fd) {
    for (int i = 0; i < 8; i++) {
        long long v = g_v91_fd_slots[i].load(std::memory_order_acquire);
        if ((v & 0xffffffffLL) == (fd & 0xffffffffLL)) {
            return static_cast<int>((v >> 40) & 0x3);
        }
    }
    return 0;
}

// v91: lib tag from a stock lib path, by substring (no libc, so the
// handler can call it). 0 = not a key lib.
static bool sc_v91_contains(const char* p, const char* needle) {
    if (p == nullptr || needle == nullptr) return false;
    int nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0) return false;
    for (int i = 0; p[i]; i++) {
        int j = 0;
        while (j < nlen && p[i + j] && p[i + j] == needle[j]) j++;
        if (j == nlen) return true;
    }
    return false;
}

static int sc_v91_lib_tag(const char* p) {
    if (sc_v91_contains(p, "libDexHelper.so")) return 1;
    if (sc_v91_contains(p, "libdexjni.so")) return 2;
    return 0;
}

// v91: maps snapshot, called from the NOTIF handler at each key
// NREDIR. Reads the pre-opened /proc/self/maps fd (lseek+read;
// neither is trapped), emits one SNAP line per anonymous PROT_EXEC
// region (plus any dexvmp-named region), then SNAP-DONE. The
// supervisor pool has 4 workers sharing one fd, so the whole
// snapshot is mutex-guarded. Record-only: never denies or rewrites.
// A maps line is "start-end perms offset dev inode [pathname]";
// the parse below is hand-rolled (no sscanf, no allocation).
static pthread_mutex_t g_v91_snap_mu = PTHREAD_MUTEX_INITIALIZER;

static void sc_v91_snapshot(const char* lib) {
    const char* tag = g_v92_probe ? "V92 SNAP" : "SNAP";
    if (g_sc_maps_fd < 0) {
        sc_slogf("%s-UNAVAIL lib=%s\n", tag, lib);
        return;
    }
    pthread_mutex_lock(&g_v91_snap_mu);
    if (lseek(g_sc_maps_fd, 0, SEEK_SET) < 0) {
        pthread_mutex_unlock(&g_v91_snap_mu);
        sc_slogf("%s-UNAVAIL lib=%s\n", tag, lib);
        return;
    }
    char chunk[8192];
    char line[512];
    int llen = 0;
    int regions = 0;
    bool capped = false;
    ssize_t r;
    while ((r = read(g_sc_maps_fd, chunk, sizeof(chunk))) > 0) {
        for (ssize_t i = 0; i < r; i++) {
            char c = chunk[i];
            if (c == '\n') {
                line[llen] = 0;
                llen = 0;
                // Parse start, end, perms.
                unsigned long start = 0, end = 0;
                int k = 0;
                while (line[k] && line[k] != '-') {
                    char ch = line[k++];
                    unsigned d = (ch >= '0' && ch <= '9')
                        ? static_cast<unsigned>(ch - '0')
                        : (ch >= 'a' && ch <= 'f')
                        ? static_cast<unsigned>(ch - 'a' + 10)
                        : (ch >= 'A' && ch <= 'F')
                        ? static_cast<unsigned>(ch - 'A' + 10)
                        : 99u;
                    if (d > 15) break;
                    start = (start << 4) | d;
                }
                if (line[k] == '-') {
                    k++;
                    while (line[k] && line[k] != ' ') {
                        char ch = line[k++];
                        unsigned d = (ch >= '0' && ch <= '9')
                            ? static_cast<unsigned>(ch - '0')
                            : (ch >= 'a' && ch <= 'f')
                            ? static_cast<unsigned>(ch - 'a' + 10)
                            : (ch >= 'A' && ch <= 'F')
                            ? static_cast<unsigned>(ch - 'A' + 10)
                            : 99u;
                        if (d > 15) break;
                        end = (end << 4) | d;
                    }
                }
                if (line[k] == ' ') k++;
                char perms[5];
                int pi = 0;
                while (pi < 4 && line[k] && line[k] != ' ') {
                    perms[pi++] = line[k++];
                }
                perms[pi] = 0;
                if (pi == 4 && perms[2] == 'x' && end > start) {
                    // Skip offset, dev, inode; the rest is pathname.
                    int fields = 0;
                    while (line[k] && fields < 3) {
                        while (line[k] == ' ') k++;
                        while (line[k] && line[k] != ' ') k++;
                        fields++;
                    }
                    while (line[k] == ' ') k++;
                    const char* pn = line + k;
                    bool is_anon = (pn[0] == 0 || pn[0] == '[');
                    bool is_dexvmp = sc_v91_contains(pn, "dexvmp");
                    if (is_anon || is_dexvmp) {
                        if (regions < 64) {
                            sc_slogf("%s 0x%lx-0x%lx %s %lu %s\n", tag,
                                     start, end, perms, end - start,
                                     is_dexvmp ? "dexvmp" : "anon");
                        } else {
                            capped = true;
                        }
                        regions++;
                    }
                }
            } else if (llen < static_cast<int>(sizeof(line)) - 1) {
                line[llen++] = c;
            }
        }
    }
    if (capped) sc_slogf("%s-CAP lib=%s\n", tag, lib);
    sc_slogf("%s-DONE lib=%s regions=%d\n", tag, lib, regions);
    pthread_mutex_unlock(&g_v91_snap_mu);
}

// Serves one notification. Returns true when the notification was
// fully consumed by SECCOMP_IOCTL_NOTIF_ADDFD (no SEND needed).
bool sc_serve_notif(struct seccomp_notif* req,
                    struct seccomp_notif_resp* resp) {
    resp->id = req->id;
    resp->val = 0;
    resp->error = 0;
    resp->flags = 0;
    long nr = req->data.nr;
    unsigned long a0 = req->data.args[0];
    unsigned long a1 = req->data.args[1];
    unsigned long a2 = req->data.args[2];
    unsigned long a3 = req->data.args[3];
    uintptr_t ip = static_cast<uintptr_t>(req->data.instruction_pointer);
    const ScModule* mod = sc_find(ip);
    const char* modname = mod ? mod->name : "?";

    // Signal-channel calls first: watch them, and never let a
    // SIGSYS be sent at the guest's request.
    long sig = -1;
    if (nr == 129 || nr == 130 || nr == 424) sig = static_cast<long>(a1);
    if (nr == 131 || nr == 297) sig = static_cast<long>(a2);
    if (sig >= 0) {
        if (sig == 31) {
            sc_slogf("NS nr=%ld sig=31 SWALLOWED by=%s tid=%u\n",
                     nr, modname, req->pid);
            resp->val = 0;
            return false;
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }
    if (nr == 134) {  // rt_sigaction
        // v70 (CM guest): swallow raw installs for the fault
        // signals — the kernel seat belongs to the raw-installed
        // witness (see the v70 note at g_segvw_raw_mode). Report
        // success without executing the call; a caller asking for
        // the previous disposition gets the true current one (the
        // witness) in kernel layout. The engine's own installs go
        // through the exempt svc trampoline and never land here;
        // foreign-process threads keep the normal path.
        if ((a0 == 11 || a0 == 7 || a0 == 4) &&
            sc_tid_is_own_thread(req->pid) &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity")) {
            unsigned long reqh = 0;
            if (a1) {
                reqh = *reinterpret_cast<unsigned long*>(
                    static_cast<uintptr_t>(a1));
            }
            sc_slogf("NS134 swallow sig=%lu req=0x%lx by=%s "
                     "tid=%u\n",
                     a0, reqh, modname, req->pid);
            if (a2) {
                unsigned long* o = reinterpret_cast<unsigned long*>(
                    static_cast<uintptr_t>(a2));
                o[0] = reinterpret_cast<unsigned long>(
                    &segvw_handler);
                o[1] = SA_SIGINFO | SA_ONSTACK;
                o[2] = 0;
                o[3] = 0;
            }
            resp->val = 0;
            resp->flags = 0;
            return false;
        }
        if (a0 == 31 && a1 != 0) {
            sc_slogf("NS134 set SIGSYS disposition by=%s tid=%u\n",
                     modname, req->pid);
        }
        // v65: also log fault-signal disposition changes (CM guest)
        // with the handler word, to catch a handler installed below
        // libsigchain via raw syscalls (invisible to the v64
        // witness's libc-level query). Own threads only for the
        // deref — the address space is this process's own.
        if ((a0 == 11 || a0 == 7 || a0 == 4) && a1 != 0 &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity")) {
            unsigned long h = 0;
            if (sc_tid_is_own_thread(req->pid)) {
                h = *reinterpret_cast<unsigned long*>(
                    static_cast<uintptr_t>(a1));
            }
            sc_slogf("NS134 set sig=%lu handler=0x%lx by=%s "
                     "tid=%u\n",
                     a0, h, modname, req->pid);
        }
        // v69 (CM guest): strip the fault-signal bits from the
        // handler's sa_mask before the install lands. While ANY
        // handler runs, the thread's mask is (saved | sa_mask |
        // signo); a fat sa_mask (sigfillset is common in
        // collection/anti-debug code) re-blocks SIGSEGV for the
        // whole handler body AND gets baked into the saved mask
        // of any nested delivery — both windows turn a hardware
        // fault into the silent masked kill the v65 procmask
        // guard cannot see. Kernel sigaction layout (aarch64):
        // handler@0, flags@8, restorer@16, mask@24 (1 word).
        if (a1 != 0 && sc_tid_is_own_thread(req->pid) &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity")) {
            unsigned long* mp = reinterpret_cast<unsigned long*>(
                static_cast<uintptr_t>(a1) + 24);
            unsigned long sm = *mp;
            const unsigned long kFaultBits =
                (1UL << 10) | (1UL << 6) | (1UL << 3);
            if (sm & kFaultBits) {
                sc_slogf("NS134 samask strip sig=%lu m=0x%lx by=%s "
                         "tid=%u\n",
                         a0, sm, modname, req->pid);
                *mp = sm & ~kFaultBits;
            }
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }
    if (nr == 139) {  // rt_sigreturn
        // v69 (CM guest): the frame-restoration hole — sigreturn
        // restores the mask saved at delivery time without any
        // rt_sigprocmask call, so a saved mask that still carries
        // fault bits (baked in by a nested delivery under a fat
        // sa_mask, or predating the v65 guard) re-blocks SIGSEGV
        // invisibly. Read the tracee's SP at syscall entry from
        // /proc/self/task/<tid>/syscall (it points at the
        // rt_sigframe), validate the frame, and strip the fault
        // bits from uc_sigmask in place before CONTINUE.
        if (sc_tid_is_own_thread(req->pid) &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity")) {
            sc_sigreturn_guard(req->pid);
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }
    if (nr == 135) {  // rt_sigprocmask
        if (sc_tid_is_own_thread(req->pid) && a1 &&
            (a0 == 0 || a0 == 2)) {
            unsigned long* setp = reinterpret_cast<unsigned long*>(
                static_cast<uintptr_t>(a1));
            unsigned long m = *setp;
            if ((m >> 30) & 1) {
                sc_slogf("NS135 block SIGSYS how=%lu by=%s tid=%u\n",
                         a0, modname, req->pid);
            }
            // v65 mask guard (CM guest): a synchronous fault
            // (SIGSEGV/SIGBUS/SIGILL) that fires while its signal
            // is blocked is force-killed by the kernel without
            // running any handler and without a tombstone — the
            // exact launch84/86/87 death fingerprint (the v64
            // witness, duly installed and never displaced, was
            // never invoked). Strip the fault-signal bits from
            // BLOCK/SETMASK sets in place (same-process
            // supervision: the set buffer is the caller's own
            // memory) and let the call continue with the patched
            // set. Bits: signal N is bit N-1 → SEGV 10, BUS 6,
            // ILL 3.
            const unsigned long kFaultBits =
                (1UL << 10) | (1UL << 6) | (1UL << 3);
            if ((m & kFaultBits) &&
                sc_streq(g_sc_guest_pkg,
                         "com.greenpoint.android.mc10086.activity")) {
                sc_slogf("NS135 guard strip how=%lu m=0x%lx by=%s "
                         "tid=%u\n",
                         a0, m, modname, req->pid);
                *setp = m & ~kFaultBits;
            }
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }

    if (nr == __NR_unlinkat) {
        // v82 (B2): refuse deletion of the CM guest's own apk
        // copy with the answer a stock install would give
        // (-EACCES), and let every other unlink through. All CM
        // unlinkat calls are logged (bounded) so a gate miss —
        // e.g. a dirfd-relative path — still leaves evidence.
        if (!sc_streq(g_sc_guest_pkg,
                      "com.greenpoint.android.mc10086.activity")) {
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            return false;
        }
        char path[256];
        sc_copy_remote_str(req->pid, a1, path, sizeof(path));
        if (sc_is_own_apk_path(path)) {
            sc_slogf("V82 BLOCK unlinkat tid=%u by=%s dirfd=%ld "
                     "path=%s -> -EACCES\n",
                     req->pid, modname, static_cast<long>(a0),
                     path);
            resp->val = 0;
            resp->error = 13;  // EACCES
            resp->flags = 0;
            return false;
        }
        // v84 (launch109): same refusal for the CM guest's
        // instance lib dir, so the post-agree bulk lib deletion
        // lands as -EACCES exactly as on a stock install.
        if (sc_is_v84_lib_path(path)) {
            sc_slogf("V84 BLOCK unlinkat tid=%u by=%s dirfd=%ld "
                     "path=%s -> -EACCES\n",
                     req->pid, modname, static_cast<long>(a0),
                     path);
            resp->val = 0;
            resp->error = 13;  // EACCES
            resp->flags = 0;
            return false;
        }
        static volatile long v82_pass_logged = 0;
        if (v82_pass_logged < 512) {
            v82_pass_logged++;
            sc_slogf("V82 pass unlinkat tid=%u by=%s dirfd=%ld "
                     "path=%s\n",
                     req->pid, modname, static_cast<long>(a0),
                     path);
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }

    // v89 (launch115): syscall-level mapping witness, record-only.
    // The BPF pre-filter already limited mmap/mprotect to PROT_EXEC
    // transitions; memfd_create is unfiltered (rare). Never deny,
    // never rewrite: log and CONTINUE, exactly like the V82 pass path.
    // Gate mirrors hooked_mmap: v89 window AND (probe-all OR CM guest).
    // by= is the supervisor's module resolution (same as V82 lines);
    // ip= is the raw syscall instruction address for offline attribution
    // against the run-as maps snapshot (v85 lesson: never resolve the
    // module inside the hot path beyond what sc_find already gives).
    if (g_v89_syscall &&
        g_v89_window_open.load(std::memory_order_relaxed) &&
        (g_v87_probe_all ||
         sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity"))) {
        if (nr == __NR_mmap || nr == __NR_mprotect ||
            nr == __NR_memfd_create) {
            static std::atomic<long> v89_logged{0};
            long n = v89_logged.fetch_add(1, std::memory_order_relaxed);
            if (n < 4096) {
                if (nr == __NR_mmap) {
                    sc_slogf("V89 MMAP tid=%u by=%s ip=0x%lx len=%lu "
                             "prot=0x%lx flags=0x%lx fd=%ld\n",
                             req->pid, modname, (unsigned long)ip, a1, a2,
                             a3, (long)req->data.args[4]);
                } else if (nr == __NR_mprotect) {
                    sc_slogf("V89 MPROTECT tid=%u by=%s ip=0x%lx "
                             "addr=0x%lx len=%lu prot=0x%lx\n",
                             req->pid, modname, (unsigned long)ip, a0, a1,
                             a2);
                } else {
                    sc_slogf("V89 MEMFD tid=%u by=%s ip=0x%lx flags=%lu\n",
                             req->pid, modname, (unsigned long)ip, a1);
                }
            } else if (n == 4096) {
                sc_slogf("V89 CAP\n");
            }
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            return false;
        }
    }

    // v92 (launch118): combined raw mapping witness, record-only.
    if (g_v92_probe &&
        g_v89_window_open.load(std::memory_order_relaxed) &&
        (g_v87_probe_all ||
         sc_streq(g_sc_guest_pkg,
                  "com.greenpoint.android.mc10086.activity"))) {
        if (nr == __NR_mmap || nr == __NR_mprotect ||
            nr == __NR_memfd_create) {
            static std::atomic<long> v92_logged{0};
            long n = v92_logged.fetch_add(1, std::memory_order_relaxed);
            if (n < 4096) {
                if (nr == __NR_mmap) {
                    sc_slogf("V92 MMAP tid=%u by=%s ip=0x%lx len=%lu "
                             "prot=0x%lx flags=0x%lx fd=%ld\n",
                             req->pid, modname, (unsigned long)ip, a1, a2,
                             a3, (long)req->data.args[4]);
                } else if (nr == __NR_mprotect) {
                    sc_slogf("V92 MPROTECT tid=%u by=%s ip=0x%lx "
                             "addr=0x%lx len=%lu prot=0x%lx\n",
                             req->pid, modname, (unsigned long)ip, a0, a1, a2);
                } else {
                    sc_slogf("V92 MEMFD tid=%u by=%s ip=0x%lx flags=%lu\n",
                             req->pid, modname, (unsigned long)ip, a1);
                }
            } else if (n == 4096) {
                sc_slogf("V92 CAP\n");
            }
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            return false;
        }
    }

    // v91 (diagnostic only, launch117): NOTIF pread existence probe.
    // BPF already pre-filtered to count 20/64; here the fd set
    // attributes the call to a loader lib. No CM gate, no window
    // gate: the fd set itself restricts attribution to key fds,
    // and the TRAP-ALIVE line is meant for noise rounds too.
    // Record-only CONTINUE.
    if ((g_v91_probe || g_v92_probe) && nr == __NR_pread64) {
        static std::atomic<long> v91_logged{0};
        static std::atomic<int> v91_alive{0};
        int lib = sc_v91_lookup_fd(static_cast<long>(a0));
        if (lib != 0) {
            long n = v91_logged.fetch_add(1, std::memory_order_relaxed);
            if (n < 64) {
                sc_slogf("%s lib=%s fd=%ld count=%lu "
                         "offset=0x%lx tid=%u seq=%ld\n",
                         g_v92_probe ? "V92 PREAD" : "V91 PREAD",
                         lib == 1 ? "DexHelper" : "dexjni",
                         static_cast<long>(a0),
                         static_cast<unsigned long>(a2),
                         static_cast<unsigned long>(a3),
                         req->pid, n);
            } else if (n == 64) {
                sc_slogf("%s\n", g_v92_probe ? "V92 CAP" : "V91 CAP");
            }
        } else if (v91_alive.fetch_add(1, std::memory_order_relaxed) == 0) {
            sc_slogf("%s fd=%ld count=%lu tid=%u\n",
                     g_v92_probe ? "V92 TRAP-ALIVE" : "V91 TRAP-ALIVE",
                     static_cast<long>(a0),
                     static_cast<unsigned long>(a2),
                     req->pid);
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }

    if (nr == __NR_openat || nr == __NR_openat2 ||
        nr == __NR_readlinkat || nr == __NR_faccessat ||
        nr == __NR_faccessat2 || nr == __NR_newfstatat) {
        char path[256];
        sc_copy_remote_str(req->pid, a1, path, sizeof(path));
        bool proc_path = false;
        for (int i = 0; path[i] && i + 4 < 250; i++) {
            if (path[i] == '/' && path[i + 1] == 'p' &&
                path[i + 2] == 'r' && path[i + 3] == 'o' &&
                path[i + 4] == 'c') {
                proc_path = true;
                break;
            }
        }
        bool shell_lib = mod && sc_streq(mod->name, "libDexHelper.so");
        if ((proc_path || shell_lib || mod == nullptr) &&
            g_sc_logged < 4000) {
            g_sc_logged++;
            sc_slogf("SC%ld tid=%u by=%s+0x%lx dirfd=%ld path=%s\n",
                     nr, req->pid, modname,
                     mod ? static_cast<unsigned long>(ip - mod->lo) : 0UL,
                     static_cast<long>(a0), path);
        }
        // v83 (log-only, openat/openat2 only): record every open
        // of a SecNeo loader lib for the CM guest. No behaviour
        // change — execution falls through to the maps/F3/CONTINUE
        // handling below exactly as before.
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            sc_is_v83_open_path(path)) {
            static volatile long v83_open_logged = 0;
            if (v83_open_logged < 512) {
                v83_open_logged++;
                sc_slogf("V83 OPEN nr=%ld tid=%u by=%s+0x%lx "
                         "dirfd=%ld path=%s\n",
                         nr, req->pid, modname,
                         mod ? static_cast<unsigned long>(ip - mod->lo) : 0UL,
                         static_cast<long>(a0), path);
            }
        }
        // v85 (log-only, openat/openat2 only): record EVERY CM
        // open request, not just dexvmp-named paths. Correction
        // to the approved design: mod is resolved from the
        // syscall-site IP, and the loader calls libc PLT (by=
        // libc.so) or unmapped code (by=?) — never from inside
        // libdexjni.so itself (its RX has no svc) — so a
        // module==loader predicate would catch nothing. The
        // loader's key-file open is found by path + timing
        // (between DexHelper load and the cL call) at analysis
        // time. No behaviour change — falls through below.
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            sc_streq(g_sc_guest_pkg,
                     "com.greenpoint.android.mc10086.activity")) {
            static volatile long v85_open_logged = 0;
            if (v85_open_logged < 16384) {
                v85_open_logged++;
                sc_slogf("V85 OPEN nr=%ld tid=%u by=%s+0x%lx "
                         "dirfd=%ld path=%s\n",
                         nr, req->pid, modname,
                         mod ? static_cast<unsigned long>(ip - mod->lo) : 0UL,
                         static_cast<long>(a0), path);
            }
        }
        if (nr == __NR_readlinkat) {
            if (!sc_tid_is_own_thread(req->pid)) {
                resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                return false;
            }
            long r = nv_seccomp_svc(nr, static_cast<long>(a0),
                                    static_cast<long>(a1),
                                    static_cast<long>(a2),
                                    static_cast<long>(a3));
            if (r < 0) {
                // Let the kernel produce the genuine result.
                resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                return false;
            }
            if (r > 0) {
                char* buf = reinterpret_cast<char*>(
                    static_cast<uintptr_t>(a2));
                long bufsz = static_cast<long>(a3);
                if (buf && bufsz > 1 && r <= bufsz && r < 500) {
                    char orig[512];
                    for (long i = 0; i < r; i++) orig[i] = buf[i];
                    orig[r] = 0;
                    char rw[512];
                    int rlen = sc_rewrite_fd_target(orig, rw, 500);
                    if (rlen > 0 && rlen < bufsz) {
                        for (int i = 0; i < rlen; i++) buf[i] = rw[i];
                        r = rlen;
                    }
                }
            }
            resp->val = r;
            return false;
        }
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            sc_path_is_maps(path)) {
            long oflags = -1;
            if (nr == __NR_openat) {
                oflags = static_cast<long>(a2);
            } else if (a2 && sc_tid_is_own_thread(req->pid)) {
                oflags = static_cast<long>(
                    *reinterpret_cast<uint64_t*>(
                        static_cast<uintptr_t>(a2)));
            }
            if (oflags >= 0 && (oflags & 3) == 0 &&
                !g_sc_maps_real) {
                long mfd = sc_serve_maps(oflags);
                if (mfd >= 0) {
                    uint64_t idv = req->id;
                    if (ioctl(g_sc_listener_fd, SC_NOTIF_ID_VALID,
                              &idv) != 0) {
                        close(static_cast<int>(mfd));
                        sc_slogf("NMAPDROP pid=%u (died during "
                                 "serve)\n", req->pid);
                        return true;
                    }
                    if (sc_tid_is_own_thread(req->pid)) {
                        // Same-process supervision: supervisor and
                        // target share one fd table, so the memfd
                        // is already a valid fd for the caller.
                        // Answer with the fd number directly in the
                        // response value — no ADDFD (on this kernel
                        // an in-process ADDFD answered "success" yet
                        // the caller never resumed; v19-v21 all
                        // wedged right there). Ownership passes to
                        // the caller: do NOT close.
                        resp->val = mfd;
                        resp->error = 0;
                        resp->flags = 0;
                        sc_slogf("NMAP tid=%u fd=%ld (direct)\n",
                                 req->pid, mfd);
                        return false;
                    }
                    // Descendant (forked checker): its fd table is
                    // a fork copy, so our memfd number means nothing
                    // there — install it into the child's table with
                    // ADDFD (the standard cross-process use case).
                    struct seccomp_notif_addfd ad;
                    memset(&ad, 0, sizeof(ad));
                    ad.id = req->id;
                    ad.srcfd = static_cast<unsigned>(mfd);
                    ad.newfd_flags = (oflags & 02000000) ? 02000000 : 0;
                    long nfd = ioctl(g_sc_listener_fd,
                                     SC_NOTIF_ADDFD, &ad);
                    close(static_cast<int>(mfd));
                    if (nfd >= 0) {
                        sc_slogf("NMAPX tid=%u fd=%ld\n", req->pid, nfd);
                        return true;
                    }
                    sc_slogf("NMAPXFAIL tid=%u errno=%d\n",
                             req->pid, errno);
                }
            }
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            return false;
        }
        if ((nr == __NR_openat || nr == __NR_openat2) &&
            !sc_path_is_maps(path)) {
            // F3 (launch82): resolve the CM stub's open of the
            // synthetic stock lib path back to the guest's real
            // lib file and emulate the open here (a CONTINUE
            // cannot substitute the path). Answer mechanics
            // mirror the maps branch above.
            char rpath[256];
            if (sc_redirect_shell_lib(path, rpath, sizeof(rpath))) {
                long oflags = -1;
                long omode = 0;
                if (nr == __NR_openat) {
                    oflags = static_cast<long>(a2);
                    omode = static_cast<long>(a3);
                } else if (a2 && sc_tid_is_own_thread(req->pid)) {
                    const uint64_t* how =
                        reinterpret_cast<const uint64_t*>(
                            static_cast<uintptr_t>(a2));
                    oflags = static_cast<long>(how[0]);
                    omode = static_cast<long>(how[1]);
                }
                if (oflags >= 0) {
                    long rfd = nv_seccomp_svc(
                        __NR_openat, -100,
                        reinterpret_cast<long>(rpath), oflags,
                        (oflags & 0100) ? omode : 0);
                    if (rfd >= 0) {
                        uint64_t idv = req->id;
                        if (ioctl(g_sc_listener_fd,
                                  SC_NOTIF_ID_VALID, &idv) != 0) {
                            close(static_cast<int>(rfd));
                            sc_slogf("NREDIRDROP tid=%u\n",
                                     req->pid);
                            return true;
                        }
                        if (sc_tid_is_own_thread(req->pid)) {
                            resp->val = rfd;
                            resp->error = 0;
                            resp->flags = 0;
                            sc_slogf("NREDIR tid=%u fd=%ld "
                                     "(direct)\n",
                                     req->pid, rfd);
                            if (g_v91_probe || g_v92_probe) {
                                int lib = sc_v91_lib_tag(path);
                                if (lib != 0) {
                                    sc_v91_record_fd(rfd, lib);
                                    sc_v91_snapshot(lib == 1 ? "DexHelper"
                                                             : "dexjni");
                                }
                            }
                            return false;
                        }
                        struct seccomp_notif_addfd ad;
                        memset(&ad, 0, sizeof(ad));
                        ad.id = req->id;
                        ad.srcfd = static_cast<unsigned>(rfd);
                        ad.newfd_flags =
                            (oflags & 02000000) ? 02000000 : 0;
                        long nfd = ioctl(g_sc_listener_fd,
                                         SC_NOTIF_ADDFD, &ad);
                        close(static_cast<int>(rfd));
                        if (nfd >= 0) {
                            sc_slogf("NREDIRX tid=%u fd=%ld\n",
                                     req->pid, nfd);
                            if (g_v91_probe || g_v92_probe) {
                                int lib = sc_v91_lib_tag(path);
                                if (lib != 0) {
                                    sc_v91_record_fd(nfd, lib);
                                    sc_v91_snapshot(lib == 1 ? "DexHelper"
                                                             : "dexjni");
                                }
                            }
                            return true;
                        }
                        sc_slogf("NREDIRXFAIL tid=%u errno=%d\n",
                                 req->pid, errno);
                    } else {
                        sc_slogf("NREDIRFAIL tid=%u path=%s\n",
                                 req->pid, rpath);
                    }
                }
            }
        }
        resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return false;
    }
    resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    return false;
}

// ------------------------------------------------------------------
// v64: synchronous-fault witness (SIGSEGV/SIGBUS/SIGILL), CM guest.
//
// launch84/86: after the user taps Agree on the CM login page, the
// OAID libs (libmsaoaidsec/libmsaoaidauth) load and the guest dies
// ~1.3 s later with NO tombstone anywhere — debuggerd never writes
// one, so some handler in the chain swallows the crash and we never
// learn the fault PC. This witness installs its own handler at
// sc_arm time (CM-gated), keeps itself installed via a periodic
// re-assert from the supervisor thread (whoever replaces a handler
// is recorded as the chain target and logged with its true-maps
// resolution), and on a fault writes one SEGVW line to the diag fd:
// signal, si_code, tid, fault addr, PC/LR plus the true-maps path
// and offset containing PC, LR and the fault address. It then
// invokes the previously registered handler itself (when it is a
// function) and restores that disposition before returning, so the
// original crash behaviour is preserved. A repeat guard drops to
// SIG_DFL on the 3rd identical entry to break re-fault loops.
// ------------------------------------------------------------------
static const int kSegvwSigs[3] = {SIGSEGV, SIGBUS, SIGILL};
struct SegvwSlot {
    struct sigaction saved;
    volatile int saved_valid;
    // v71: `saved` pre-translated to raw kernel layout (handler,
    // flags, first mask word), recorded wherever `saved` is set, so
    // the handler can step aside with one raw rt_sigaction and no
    // libc call (see the v71 note in segvw_handler).
    volatile unsigned long saved_kh;
    volatile unsigned long saved_kf;
    volatile unsigned long saved_km;
    volatile int saved_k_valid;
    volatile unsigned long long last_pc;
    volatile long last_tid;
    volatile int repeats;
};
static SegvwSlot g_segvw[3];
static volatile int g_segvw_armed = 0;

// v70 (CM guest only): the witness takes the KERNEL seat via raw
// rt_sigaction through the exempt svc trampoline. The historical
// libc install only registers the witness in libsigchain's
// registry: any raw guest install can stomp the kernel seat
// invisibly (launch92: the shell payload reset SIGSEGV to SIG_DFL
// twice while the registry — and the libc-level query in
// segvw_reassert — kept showing the witness as installed), and
// any later libc-level registration can replace it in the
// registry. Latched in segvw_install() from the guest package;
// non-CM guests keep the libc path exactly as before.
static volatile int g_segvw_raw_mode = 0;
struct SegvwKAct {
    unsigned long handler;
    unsigned long flags;
    unsigned long restorer;
    unsigned long mask;
};
static long segvw_raw_sigaction(int sig, const SegvwKAct* act,
                                SegvwKAct* old) {
    return nv_seccomp_svc(__NR_rt_sigaction, sig,
                          reinterpret_cast<long>(act),
                          reinterpret_cast<long>(old), 8);
}
static void segvw_raw_query(int sig, SegvwKAct* old) {
    memset(old, 0, sizeof(*old));
    segvw_raw_sigaction(sig, nullptr, old);
}
// v71: record a libc-shape disposition as the chain target AND its
// raw-kernel translation. Called from install/reassert (normal
// thread context) only — never from the handler.
static void segvw_record_saved(int idx, const struct sigaction& sa) {
    SegvwSlot& s = g_segvw[idx];
    s.saved = sa;
    s.saved_valid = 1;
    s.saved_kh = (sa.sa_flags & SA_SIGINFO)
                     ? reinterpret_cast<unsigned long>(
                           reinterpret_cast<void*>(sa.sa_sigaction))
                     : reinterpret_cast<unsigned long>(
                           reinterpret_cast<void*>(sa.sa_handler));
    s.saved_kf = static_cast<unsigned long>(sa.sa_flags);
    unsigned long m = 0;
    for (int sgn = 1; sgn <= 64; sgn++) {
        if (sigismember(&sa.sa_mask, sgn) == 1) {
            m |= (1UL << (sgn - 1));
        }
    }
    s.saved_km = m;
    s.saved_k_valid = 1;
}
// v71: step-aside bookkeeping. Set by the handler when it yields
// the kernel seat to the saved disposition; segvw_reassert re-arms
// the witness after a grace delay and does not log a "displaced"
// line for a seat holder the handler itself installed.
static volatile int g_segvw_stepaside_pending[3];
static volatile long g_segvw_last_stepaside_ms = 0;
static volatile int g_segvw_in_handler = 0;
static char g_segvw_maps[512 * 1024];

static int segvw_index(int sig) {
    for (int i = 0; i < 3; i++) {
        if (kSegvwSigs[i] == sig) return i;
    }
    return -1;
}

static long segvw_read_maps() {
    static const char kSelfMaps[] = "/proc/self/maps";
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(kSelfMaps), 0, 0);
    if (fd < 0) return -1;
    long total = 0;
    const long cap = static_cast<long>(sizeof(g_segvw_maps));
    while (total < cap) {
        long n = nv_seccomp_svc(__NR_read, fd,
                                 reinterpret_cast<long>(
                                     g_segvw_maps + total),
                                 cap - total, 0);
        if (n <= 0) break;
        total += n;
    }
    nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
    return total;
}

// Resolve addr against a maps image: on hit, copy the line's path
// (first '/' to end of line) into path_out and the line's start
// into *base_out so the caller can print path+offset.
static bool segvw_resolve(const char* buf, long n,
                          unsigned long long addr,
                          unsigned long long* base_out,
                          char* path_out, int pcap) {
    long pos = 0;
    while (pos < n) {
        long eol = pos;
        while (eol < n && buf[eol] != '\n') eol++;
        unsigned long long st = 0, en = 0;
        long i = pos;
        bool ok = true;
        for (; i < eol && buf[i] != '-'; i++) {
            char c = buf[i];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else { ok = false; break; }
            st = (st << 4) | static_cast<unsigned long long>(d);
        }
        if (ok) {
            for (i++; i < eol && buf[i] != ' '; i++) {
                char c = buf[i];
                int d;
                if (c >= '0' && c <= '9') d = c - '0';
                else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
                else { ok = false; break; }
                en = (en << 4) | static_cast<unsigned long long>(d);
            }
        }
        if (ok && addr >= st && addr < en) {
            long ps = -1;
            for (long j = pos; j < eol; j++) {
                if (buf[j] == '/') { ps = j; break; }
            }
            int o = 0;
            if (ps >= 0) {
                while (ps < eol && o < pcap - 1) {
                    path_out[o++] = buf[ps++];
                }
            }
            path_out[o] = 0;
            *base_out = st;
            return true;
        }
        pos = eol + 1;
    }
    return false;
}

static void segvw_append_resolved(char* line, int& len, int cap,
                                  const char* tag,
                                  const char* maps, long total,
                                  unsigned long long addr) {
    unsigned long long base = 0;
    char path[256];
    if (segvw_resolve(maps, total, addr, &base, path,
                      static_cast<int>(sizeof(path)))) {
        sc_app(line, len, cap, tag);
        sc_app(line, len, cap, path);
        sc_app(line, len, cap, "+0x");
        sc_app_hex(line, len, cap, addr - base);
    }
}

// Copy the RAW maps line (start-end perms offset dev inode path)
// for which=-1/0/+1 relative to the line containing addr into out.
// The neighbour lines expose the guard-page layout around a fault.
static bool segvw_line_at(const char* buf, long n,
                          unsigned long long addr, int which,
                          char* out, int ocap) {
    long pos = 0;
    long prev_start = -1;
    long hit_start = -1, hit_end = -1;
    while (pos < n) {
        long eol = pos;
        while (eol < n && buf[eol] != '\n') eol++;
        unsigned long long st = 0, en = 0;
        long i = pos;
        bool ok = true;
        for (; i < eol && buf[i] != '-'; i++) {
            char c = buf[i];
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else { ok = false; break; }
            st = (st << 4) | static_cast<unsigned long long>(d);
        }
        if (ok) {
            for (i++; i < eol && buf[i] != ' '; i++) {
                char c = buf[i];
                int d;
                if (c >= '0' && c <= '9') d = c - '0';
                else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
                else { ok = false; break; }
                en = (en << 4) | static_cast<unsigned long long>(d);
            }
        }
        if (ok && addr >= st && addr < en) {
            hit_start = pos;
            hit_end = eol;
            break;
        }
        prev_start = pos;
        pos = eol + 1;
    }
    if (hit_start < 0) return false;
    long from = -1, to = -1;
    if (which == 0) {
        from = hit_start;
        to = hit_end;
    } else if (which < 0) {
        if (prev_start < 0) return false;
        from = prev_start;
        to = hit_start - 1;  // exclude the '\n' between the lines
        if (to < from) return false;
    } else {
        from = hit_end + 1;
        if (from >= n) return false;
        to = from;
        while (to < n && buf[to] != '\n') to++;
    }
    int o = 0;
    while (from < to && o < ocap - 1) out[o++] = buf[from++];
    out[o] = 0;
    return o > 0;
}

// Best-effort: the faulting thread's name. The handler runs on the
// faulting thread itself, so thread-self/comm names exactly it.
static void segvw_read_comm(char* out, int ocap) {
    static const char kComm[] = "/proc/thread-self/comm";
    out[0] = 0;
    long fd = nv_seccomp_svc(__NR_openat, -100,
                             reinterpret_cast<long>(kComm), 0, 0);
    if (fd < 0) return;
    long n = nv_seccomp_svc(__NR_read, fd,
                             reinterpret_cast<long>(out), ocap - 1, 0);
    nv_seccomp_svc(__NR_close, fd, 0, 0, 0);
    if (n < 0) n = 0;
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) n--;
    out[n] = 0;
}

static void segvw_handler(int sig, siginfo_t* si, void* uct) {
    int idx = segvw_index(sig);
    if (idx < 0) return;
    SegvwSlot& slot = g_segvw[idx];
    ucontext_t* uc = static_cast<ucontext_t*>(uct);
    unsigned long long pc = uc ? uc->uc_mcontext.pc : 0;
    unsigned long long lr = uc ? uc->uc_mcontext.regs[30] : 0;
    unsigned long long fault =
        si ? reinterpret_cast<unsigned long long>(si->si_addr) : 0;
    long tid = nv_seccomp_svc(__NR_gettid, 0, 0, 0, 0);
    // v71: in raw mode, a SIGSEGV with si_code SEGV_MAPERR and a
    // fault address in the null page is ART's everyday implicit
    // null-check traffic (launch93: every captured fault was this
    // class; libsigchain's claimed-signal machinery exists to turn
    // them into Java exceptions). Benign faults are not logged —
    // they fire constantly in a healthy process.
    bool benign = g_segvw_raw_mode && sig == SIGSEGV && si != nullptr &&
                  si->si_code == SEGV_MAPERR && fault < 0x10000ULL;
    if (slot.last_pc == pc && slot.last_tid == tid) {
        slot.repeats++;
    } else {
        slot.last_pc = pc;
        slot.last_tid = tid;
        slot.repeats = 1;
    }
    if (!g_segvw_in_handler && !benign) {
        g_segvw_in_handler = 1;
        char line[1600];
        int len = 0;
        const int cap = static_cast<int>(sizeof(line));
        sc_app(line, len, cap, "SEGVW sig=");
        sc_app_dec(line, len, cap, sig);
        sc_app(line, len, cap, " code=");
        sc_app_dec(line, len, cap, si ? si->si_code : 0);
        sc_app(line, len, cap, " tid=");
        sc_app_dec(line, len, cap, tid);
        sc_app(line, len, cap, " fault=0x");
        sc_app_hex(line, len, cap, fault);
        sc_app(line, len, cap, " pc=0x");
        sc_app_hex(line, len, cap, pc);
        sc_app(line, len, cap, " lr=0x");
        sc_app_hex(line, len, cap, lr);
        long total = segvw_read_maps();
        if (total > 0) {
            segvw_append_resolved(line, len, cap, " pc_in=",
                                  g_segvw_maps, total, pc);
            segvw_append_resolved(line, len, cap, " lr_in=",
                                  g_segvw_maps, total, lr);
            if (fault) {
                segvw_append_resolved(line, len, cap, " fault_in=",
                                      g_segvw_maps, total, fault);
            }
        }
        sc_app(line, len, cap, "\n");
        line[len] = 0;
        if (g_sc_log_fd >= 0) {
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(line), len, 0);
        }
        // v67 witness++: argument registers + faulting thread name
        // (SEGVW2) and the RAW maps lines for fault and PC with the
        // fault line's neighbours (SEGVW3) — launch89 showed the
        // path-only resolution throws away exactly the facts that
        // name the mapping (perms, inode, bracket name, guards).
        if (g_sc_log_fd >= 0) {
            char l2[1200];
            int len2 = 0;
            const int cap2 = static_cast<int>(sizeof(l2));
            sc_app(l2, len2, cap2, "SEGVW2 tid=");
            sc_app_dec(l2, len2, cap2, tid);
            sc_app(l2, len2, cap2, " comm=");
            char comm[64];
            segvw_read_comm(comm, static_cast<int>(sizeof(comm)));
            sc_app(l2, len2, cap2, comm[0] ? comm : "?");
            if (uc) {
                for (int r = 0; r < 8; r++) {
                    sc_app(l2, len2, cap2, " x");
                    sc_app_dec(l2, len2, cap2, r);
                    sc_app(l2, len2, cap2, "=0x");
                    sc_app_hex(l2, len2, cap2,
                               uc->uc_mcontext.regs[r]);
                }
                sc_app(l2, len2, cap2, " sp=0x");
                sc_app_hex(l2, len2, cap2, uc->uc_mcontext.sp);
            }
            sc_app(l2, len2, cap2, "\n");
            nv_seccomp_svc(__NR_write, g_sc_log_fd,
                           reinterpret_cast<long>(l2), len2, 0);
            if (total > 0) {
                struct SegvwRow {
                    const char* tag;
                    unsigned long long a;
                    int w;
                };
                const SegvwRow rows[4] = {
                    {"SEGVW3 F=", fault, 0},
                    {"SEGVW3 F-=", fault, -1},
                    {"SEGVW3 F+=", fault, 1},
                    {"SEGVW3 P=", pc, 0},
                };
                for (int k = 0; k < 4; k++) {
                    if (k < 3 && fault == 0) continue;
                    char raw[232];
                    if (!segvw_line_at(g_segvw_maps, total, rows[k].a,
                                       rows[k].w, raw,
                                       static_cast<int>(sizeof(raw)))) {
                        continue;
                    }
                    char l3[320];
                    int len3 = 0;
                    const int cap3 = static_cast<int>(sizeof(l3));
                    sc_app(l3, len3, cap3, rows[k].tag);
                    sc_app(l3, len3, cap3, raw);
                    sc_app(l3, len3, cap3, "\n");
                    nv_seccomp_svc(__NR_write, g_sc_log_fd,
                                   reinterpret_cast<long>(l3), len3, 0);
                }
            }
        }
        g_segvw_in_handler = 0;
    }
    if (g_segvw_raw_mode) {
        // v71 step-aside (replaces chaining in raw mode). launch93
        // proved the v70 chain arrangement kills the guest: calling
        // the chain dispatcher as a plain function does not resolve
        // ART's implicit-check faults (they re-fault identically),
        // and the libc sigaction() calls below — restoring `saved`,
        // the DFL repeat guard — pass through libsigchain's
        // interposition, which logs a stack and sets SIGSEGV to
        // SIG_DFL; the next benign fault is then fatal. So: make NO
        // libc call here. Raw-install the saved disposition (the
        // chain dispatcher, pre-translated at record time) into the
        // kernel seat and return; the re-executed fault reaches the
        // dispatcher as a genuine kernel-invoked handler, which
        // converts benign faults to Java exceptions and sends real
        // ones down the normal debuggerd path (already logged
        // above unless benign). segvw_reassert re-arms the witness
        // after a grace delay. With no saved recorded, the zeroed
        // act installs SIG_DFL — a real fault keeps its stock
        // outcome instead of looping.
        SegvwKAct k;
        memset(&k, 0, sizeof(k));
        if (slot.saved_k_valid) {
            k.handler = slot.saved_kh;
            k.flags = slot.saved_kf;
            k.mask = slot.saved_km;
        }
        segvw_raw_sigaction(sig, &k, nullptr);
        struct timespec ts;
        memset(&ts, 0, sizeof(ts));
        nv_seccomp_svc(__NR_clock_gettime, CLOCK_MONOTONIC,
                       reinterpret_cast<long>(&ts), 0, 0);
        g_segvw_last_stepaside_ms =
            ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
        g_segvw_stepaside_pending[idx] = 1;
        return;
    }
    // Chain: invoke the previously registered handler ourselves
    // (function case), then restore its disposition and return so
    // an unhandled fault re-delivers exactly as it would have
    // without the witness. Repeat guard: 3rd identical entry goes
    // straight to SIG_DFL.
    struct sigaction saved;
    bool have_saved = slot.saved_valid != 0;
    if (have_saved) saved = slot.saved;
    if (slot.repeats >= 3) {
        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        sigaction(sig, &dfl, nullptr);
        return;
    }
    if (have_saved) {
        void* h = (saved.sa_flags & SA_SIGINFO)
                      ? reinterpret_cast<void*>(saved.sa_sigaction)
                      : reinterpret_cast<void*>(saved.sa_handler);
        if (h != nullptr && h != reinterpret_cast<void*>(&segvw_handler) &&
            saved.sa_handler != SIG_DFL &&
            saved.sa_handler != SIG_IGN) {
            if (saved.sa_flags & SA_SIGINFO) {
                saved.sa_sigaction(sig, si, uct);
            } else {
                saved.sa_handler(sig);
            }
        }
        sigaction(sig, &saved, nullptr);
    } else {
        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        sigaction(sig, &dfl, nullptr);
    }
}

static void segvw_install_one(int idx, bool log_it) {
    int sig = kSegvwSigs[idx];
    struct sigaction cur;
    memset(&cur, 0, sizeof(cur));
    if (sigaction(sig, nullptr, &cur) == 0) {
        segvw_record_saved(idx, cur);
    }
    if (g_segvw_raw_mode) {
        // v70: raw install — the witness takes the kernel seat
        // itself (chaining still goes to the libc-view `saved`
        // disposition recorded above).
        SegvwKAct k;
        memset(&k, 0, sizeof(k));
        k.handler =
            reinterpret_cast<unsigned long>(&segvw_handler);
        k.flags = SA_SIGINFO | SA_ONSTACK;
        segvw_raw_sigaction(sig, &k, nullptr);
    } else {
        struct sigaction ours;
        memset(&ours, 0, sizeof(ours));
        ours.sa_sigaction = &segvw_handler;
        sigemptyset(&ours.sa_mask);
        ours.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigaction(sig, &ours, nullptr);
    }
    if (log_it && g_sc_log_fd >= 0) {
        char line[256];
        int len = 0;
        const int cap = static_cast<int>(sizeof(line));
        sc_app(line, len, cap, "SEGVW armed sig=");
        sc_app_dec(line, len, cap, sig);
        sc_app(line, len, cap, " prev=0x");
        void* prev = (cur.sa_flags & SA_SIGINFO)
                         ? reinterpret_cast<void*>(cur.sa_sigaction)
                         : reinterpret_cast<void*>(cur.sa_handler);
        sc_app_hex(line, len, cap,
                   reinterpret_cast<unsigned long long>(prev));
        sc_app(line, len, cap, "\n");
        line[len] = 0;
        ssize_t u = write(g_sc_log_fd, line, len);
        (void)u;
    }
}

static void segvw_install() {
    // v75: raw-seat mode OFF again (latched 0 for every guest,
    // exactly the v72 seat configuration) — the ONLY change vs
    // v74. Everything else stays: the emutls tid-slot guards, the
    // v74 svc-jump tid fetch, NS134 swallow, all logging; the
    // v70/v71 raw code stays in-tree dormant. Rationale: launch97
    // (v74 = v73 seat + svc tid) cleared the enumeration phase
    // 4/4 (the gettid recursion is gone) but all four guests then
    // died before the consent click from ART JIT implicit null
    // checks (fault=0) delivered fatally — launch94's killer B,
    // 4/4 under the raw seat, while the step-aside demonstrably
    // worked several times per run (rearm counts 1-5). Under the
    // v69 libc seat this phase passed repeatedly and the guest
    // reached consent + ZWRisk load. Pre-registered reading for
    // launch98: if startup AND the post-consent phase both hold,
    // killer A (emutls, fixed in v72/v74) retroactively explains
    // the launch89-92 deaths; if the post-consent death recurs
    // with no SEGVW fault and no tombstone, witness design is
    // revisited with that data.
    g_segvw_raw_mode = 0;
    static unsigned char altstack_mem[128 * 1024];
    stack_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = altstack_mem;
    ss.ss_size = sizeof(altstack_mem);
    ss.ss_flags = 0;
    sigaltstack(&ss, nullptr);
    for (int i = 0; i < 3; i++) segvw_install_one(i, true);
    g_segvw_armed = 1;
}

// Re-assert from the supervisor thread (~every 50 ms): if some
// library replaced one of the witnessed handlers, record the
// replacer as the chain target, log who it is (true-maps
// resolution), and reinstall the witness on top.
static long g_segvw_last_check_ms = 0;
static void segvw_reassert() {
    if (!g_segvw_armed) return;
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    nv_seccomp_svc(__NR_clock_gettime, CLOCK_MONOTONIC,
                   reinterpret_cast<long>(&ts), 0, 0);
    long now = ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
    if (now - g_segvw_last_check_ms < 50) return;
    g_segvw_last_check_ms = now;
    if (g_segvw_raw_mode) {
        // v70: poll the TRUE kernel disposition (the libc query
        // below reads libsigchain's registry and cannot see raw
        // displacement). Adopt a displacer as the chain target and
        // re-seat the witness raw.
        for (int i = 0; i < 3; i++) {
            int sig = kSegvwSigs[i];
            SegvwKAct cur;
            segvw_raw_query(sig, &cur);
            if (cur.handler ==
                reinterpret_cast<unsigned long>(&segvw_handler)) {
                continue;
            }
            // v71: the handler may have stepped aside to the saved
            // disposition on purpose. Give the dispatcher a grace
            // window to consume the re-delivered fault, then re-arm
            // quietly — the saved target is unchanged and this is
            // not a displacement.
            if (g_segvw_stepaside_pending[i] &&
                g_segvw[i].saved_k_valid &&
                cur.handler == g_segvw[i].saved_kh) {
                if (now - g_segvw_last_stepaside_ms < 300) continue;
                g_segvw_stepaside_pending[i] = 0;
                sc_slogf("SEGVW rearm sig=%d (stepaside)\n", sig);
                SegvwKAct k;
                memset(&k, 0, sizeof(k));
                k.handler =
                    reinterpret_cast<unsigned long>(&segvw_handler);
                k.flags = SA_SIGINFO | SA_ONSTACK;
                segvw_raw_sigaction(sig, &k, nullptr);
                continue;
            }
            struct sigaction nv;
            memset(&nv, 0, sizeof(nv));
            nv.sa_flags = static_cast<int>(cur.flags);
            if (cur.flags & SA_SIGINFO) {
                nv.sa_sigaction =
                    reinterpret_cast<void (*)(int, siginfo_t*,
                                              void*)>(cur.handler);
            } else {
                nv.sa_handler =
                    reinterpret_cast<void (*)(int)>(cur.handler);
            }
            sigemptyset(&nv.sa_mask);
            for (int s = 1; s <= 64; s++) {
                if (cur.mask & (1UL << (s - 1))) {
                    sigaddset(&nv.sa_mask, s);
                }
            }
            segvw_record_saved(i, nv);
            sc_slogf("SEGVW displaced sig=%d by=0x%lx (raw seat)\n",
                     sig, cur.handler);
            SegvwKAct k;
            memset(&k, 0, sizeof(k));
            k.handler =
                reinterpret_cast<unsigned long>(&segvw_handler);
            k.flags = SA_SIGINFO | SA_ONSTACK;
            segvw_raw_sigaction(sig, &k, nullptr);
        }
        return;
    }
    for (int i = 0; i < 3; i++) {
        int sig = kSegvwSigs[i];
        struct sigaction cur;
        memset(&cur, 0, sizeof(cur));
        if (sigaction(sig, nullptr, &cur) != 0) continue;
        void* curh = (cur.sa_flags & SA_SIGINFO)
                         ? reinterpret_cast<void*>(cur.sa_sigaction)
                         : reinterpret_cast<void*>(cur.sa_handler);
        if (curh == reinterpret_cast<void*>(&segvw_handler)) {
            continue;
        }
        segvw_record_saved(i, cur);
        if (g_sc_log_fd >= 0) {
            char line[1200];
            int len = 0;
            const int cap = static_cast<int>(sizeof(line));
            sc_app(line, len, cap, "SEGVW displaced sig=");
            sc_app_dec(line, len, cap, sig);
            sc_app(line, len, cap, " by=0x");
            sc_app_hex(line, len, cap,
                       reinterpret_cast<unsigned long long>(curh));
            long total = segvw_read_maps();
            if (total > 0 && curh != nullptr) {
                segvw_append_resolved(
                    line, len, cap, " in=", g_segvw_maps, total,
                    reinterpret_cast<unsigned long long>(curh));
            }
            sc_app(line, len, cap, "\n");
            line[len] = 0;
            ssize_t u = write(g_sc_log_fd, line, len);
            (void)u;
        }
        struct sigaction ours;
        memset(&ours, 0, sizeof(ours));
        ours.sa_sigaction = &segvw_handler;
        sigemptyset(&ours.sa_mask);
        ours.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigaction(sig, &ours, nullptr);
    }
}

void* sc_supervisor_thread(void*) {
    while (g_sc_mode == 0) usleep(200);
    if (g_sc_mode == 2) {
        sc_watchdog_main(nullptr);
        return nullptr;
    }
    if (g_sc_mode != 1) return nullptr;
    fcntl(g_sc_listener_fd, F_SETFL, O_NONBLOCK);
    static volatile int sc_pool_spawned = 0;
    bool is_first_worker =
        __sync_bool_compare_and_swap(&sc_pool_spawned, 0, 1);
    if (is_first_worker) {
        for (int i = 1; i < 4; i++) {
            pthread_t extra;
            pthread_create(&extra, nullptr, sc_supervisor_thread,
                           nullptr);
        }
    }
    void* reqbuf = malloc(sizeof(struct seccomp_notif));
    void* respbuf = malloc(sizeof(struct seccomp_notif_resp));
    if (!reqbuf || !respbuf) return nullptr;
    static volatile unsigned sc_serve_seq = 0;
    int idle = 0;
    while (g_sc_armed) {
        if (is_first_worker) segvw_reassert();
        memset(reqbuf, 0, sizeof(struct seccomp_notif));
        if (ioctl(g_sc_listener_fd, SC_NOTIF_RECV, reqbuf) == 0) {
            struct seccomp_notif* req =
                static_cast<struct seccomp_notif*>(reqbuf);
            uint64_t id = req->id;
            unsigned seq = ++sc_serve_seq;
            if (ioctl(g_sc_listener_fd, SC_NOTIF_ID_VALID, &id) == 0) {
                struct seccomp_notif_resp* resp =
                    static_cast<struct seccomp_notif_resp*>(respbuf);
                memset(resp, 0, sizeof(struct seccomp_notif_resp));
                bool consumed = sc_serve_notif(req, resp);
                if (!consumed) {
                    uint64_t id2 = req->id;
                    if (ioctl(g_sc_listener_fd, SC_NOTIF_ID_VALID,
                              &id2) == 0) {
                        resp->id = req->id;
                        long sr = ioctl(g_sc_listener_fd,
                                        SC_NOTIF_SEND, resp);
                        if (sr != 0) {
                            sc_slogf("SENDFAIL #%u nr=%lld "
                                     "errno=%d\n",
                                     seq,
                                     (long long)req->data.nr,
                                     errno);
                        }
                    } else {
                        sc_slogf("DROP #%u nr=%lld pid=%u (died "
                                 "during serve)\n",
                                 seq, (long long)req->data.nr,
                                 req->pid);
                    }
                }
            }
        } else {
            usleep(1000);
            if (is_first_worker && (++idle % 200) == 0) {
                sc_watchdog_threads();
            }
        }
    }
    return nullptr;
}
#endif  // __aarch64__

int sc_arm(const char* log_path) {
#if !defined(__aarch64__)
    (void)log_path;
    return -1;
#else
    std::lock_guard<std::mutex> arm_lock(g_sc_arm_mutex);
    if (g_sc_armed) return 0;
    g_sc_module_count = 0;
    dl_iterate_phdr(sc_phdr_cb, nullptr);

    // Capture the guest package for handler-side rewriting.
    {
        const std::string& pkg = g_spoofed_package_name;
        size_t n = pkg.size();
        if (n > 120) n = 120;
        memcpy(g_sc_guest_pkg, pkg.data(), n);
        g_sc_guest_pkg[n] = 0;
    }

    // Per-process log file: <log_path>-<pid>.log, so a dying stub's
    // evidence is not wiped by the next stub's arm.
    char eff_path[512];
    {
        int el = 0;
        const int ecap = static_cast<int>(sizeof(eff_path));
        sc_app(eff_path, el, ecap, log_path);
        sc_app(eff_path, el, ecap, "-");
        sc_app_dec(eff_path, el, ecap, getpid());
        sc_app(eff_path, el, ecap, ".log");
        eff_path[el] = 0;
    }

    int fd = open(eff_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    g_sc_log_fd = fd;
    if (fd >= 0) {
        char hdr[256];
        int len = 0;
        const int cap = static_cast<int>(sizeof(hdr));
        sc_app(hdr, len, cap, "SECCOMP-DIAG armed, modules=");
        sc_app_dec(hdr, len, cap, g_sc_module_count);
        sc_app(hdr, len, cap, " trampoline=0x");
        sc_app_hex(hdr, len, cap,
                   reinterpret_cast<uintptr_t>(&nv_seccomp_svc_point));
        sc_app(hdr, len, cap, "\n");
        hdr[len] = 0;
        ssize_t unused = write(fd, hdr, len);
        (void)unused;
        // Dump the module table once per arm so unattributed trap PCs
        // can be resolved offline against the same process's ranges.
        for (int i = 0; i < g_sc_module_count; i++) {
            char ml[512];
            int mlen = 0;
            const int mcap = static_cast<int>(sizeof(ml));
            sc_app(ml, mlen, mcap, "MOD 0x");
            sc_app_hex(ml, mlen, mcap, g_sc_modules[i].lo);
            sc_app(ml, mlen, mcap, "-0x");
            sc_app_hex(ml, mlen, mcap, g_sc_modules[i].hi);
            sc_app(ml, mlen, mcap, " ");
            sc_app(ml, mlen, mcap, g_sc_modules[i].name);
            sc_app(ml, mlen, mcap, "\n");
            ml[mlen] = 0;
            ssize_t u2 = write(fd, ml, mlen);
            (void)u2;
        }
    }

    {
        // Control flag: <log dir>/sc-empty-filter
        char flag[512];
        int fl = 0;
        const int fcap = static_cast<int>(sizeof(flag));
        const char* slash = nullptr;
        for (const char* p = log_path; *p; p++) {
            if (*p == '/') slash = p;
        }
        if (slash) {
            for (const char* p = log_path; p < slash; p++) {
                if (fl < fcap - 1) flag[fl++] = *p;
            }
        }
        sc_app(flag, fl, fcap, "/sc-empty-filter");
        flag[fl] = 0;
        int ffd = open(flag, O_RDONLY);
        if (ffd >= 0) {
            close(ffd);
            g_sc_empty_filter = true;
            if (g_sc_log_fd >= 0) {
                const char note[] = "MODE empty-filter (control)\n";
                ssize_t u = write(g_sc_log_fd, note, sizeof(note) - 1);
                (void)u;
            }
        }
    }
    {
        // Bisection flags: sc-lean (existence), sc-trapmask (2 hex).
        char flag2[512];
        const int fcap = static_cast<int>(sizeof(flag2));
        const char* slash = nullptr;
        for (const char* p = log_path; *p; p++) {
            if (*p == '/') slash = p;
        }
        const int dirlen = slash ? static_cast<int>(slash - log_path) : 0;
        auto sibling = [&](const char* leaf) -> const char* {
            int fl = 0;
            for (int i = 0; i < dirlen && fl < fcap - 24; i++)
                flag2[fl++] = log_path[i];
            sc_app(flag2, fl, fcap, leaf);
            flag2[fl] = 0;
            return flag2;
        };

        // v106: explicit kill switch for the whole seccomp diagnostic.
        // The existing launch harness can create this sibling flag for a
        // clean runtime comparison without changing Java state or clearing
        // the guest. Mark the process armed so a duplicate JNI call is a
        // harmless no-op after the diagnostic has been disabled.
        int disablefd = open(sibling("/sc-disable-seccomp-diag"), O_RDONLY);
        if (disablefd >= 0) {
            close(disablefd);
            g_sc_armed = 1;
            g_sc_mode = 3;
            if (g_sc_log_fd >= 0) {
                const char note[] = "MODE seccomp-disabled-v106\n";
                ssize_t u = write(g_sc_log_fd, note, sizeof(note) - 1);
                (void)u;
            }
            LOGI("seccomp-diag: disabled by sc-disable-seccomp-diag (v106)");
            return 0;
        }

        // v106 default: do not take over guest fault signals. The old
        // witness remains available as an explicit opt-in for experiments
        // that need its signal telemetry.
        int witnessfd = open(sibling("/sc-enable-fault-witness"), O_RDONLY);
        if (witnessfd >= 0) {
            close(witnessfd);
            g_sc_fault_witness = true;
        }
        int lfd = open(sibling("/sc-lean"), O_RDONLY);
        if (lfd >= 0) {
            close(lfd);
            g_sc_lean = true;
        }
        int rfd = open(sibling("/sc-maps-real"), O_RDONLY);
        if (rfd >= 0) {
            close(rfd);
            g_sc_maps_real = true;
        }
        int mfd = open(sibling("/sc-trapmask"), O_RDONLY);
        if (mfd >= 0) {
            char mb[8] = {0};
            ssize_t mn = read(mfd, mb, sizeof(mb) - 1);
            close(mfd);
            if (mn > 0) {
                unsigned v = 0;
                bool any = false;
                for (int i = 0; i < mn; i++) {
                    char c = mb[i];
                    int d = (c >= '0' && c <= '9') ? c - '0'
                            : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                            : (c >= 'A' && c <= 'F') ? c - 'A' + 10
                                                     : -1;
                    if (d < 0) break;
                    v = v * 16 + static_cast<unsigned>(d);
                    any = true;
                }
                if (any) g_sc_trap_mask = v & 0x7F;
            }
        }
        if (g_sc_empty_filter) g_sc_trap_mask = 0;
        // v89: arm the syscall-level mapping probe when the flag file
        // exists. Read here (before the MODE note and the filter
        // install below) so both see the same value.
        int yfd = open(sibling("/sc-mmap-syscall"), O_RDONLY);
        if (yfd >= 0) {
            close(yfd);
            g_v89_syscall = true;
        }
        // v90: arm the INIT 后 BSS probe when the flag file exists.
        // Same position as v89, so the MODE note below sees it.
        int bfd = open(sibling("/sc-bss-probe"), O_RDONLY);
        if (bfd >= 0) {
            close(bfd);
            g_v90_bss_probe = true;
        }
        // v91: arm the NOTIF pread + maps snapshot probe when the
        // flag file exists. Same position as v89/v90, so the MODE
        // note below sees it. The maps fd is opened HERE (before
        // the filter install below) because the supervisor thread's
        // own openat would trap once the filter is live. If the
        // open fails, the pread half still works; snapshots report
        // SNAP-UNAVAIL.
        int pfd = open(sibling("/sc-v91-probe"), O_RDONLY);
        if (pfd >= 0) {
            close(pfd);
            g_v91_probe = true;
            int mfd = open("/proc/self/maps", O_RDONLY);
            if (mfd >= 0) g_sc_maps_fd = mfd;
        }
        // v92: arm the combined pread + executable-mapping witness.
        int p92fd = open(sibling("/sc-v92-probe"), O_RDONLY);
        if (p92fd >= 0) {
            close(p92fd);
            g_v92_probe = true;
            int mfd = open("/proc/self/maps", O_RDONLY);
            if (mfd >= 0) g_sc_maps_fd = mfd;
        }
        if (g_sc_log_fd >= 0) {
            char note[96];
            int nl = 0;
            const int ncap = static_cast<int>(sizeof(note));
            sc_app(note, nl, ncap, "MODE lean=");
            sc_app_dec(note, nl, ncap, g_sc_lean ? 1 : 0);
            sc_app(note, nl, ncap, " trapmask=0x");
            sc_app_hex(note, nl, ncap, g_sc_trap_mask);
            sc_app(note, nl, ncap, " maps_real=");
            sc_app_dec(note, nl, ncap, g_sc_maps_real ? 1 : 0);
            sc_app(note, nl, ncap, " v89=");
            sc_app_dec(note, nl, ncap, g_v89_syscall ? 1 : 0);
            sc_app(note, nl, ncap, " v90b=");
            sc_app_dec(note, nl, ncap, g_v90_bss_probe ? 1 : 0);
            sc_app(note, nl, ncap, " v91=");
            sc_app_dec(note, nl, ncap, g_v91_probe ? 1 : 0);
            sc_app(note, nl, ncap, " v92=");
            sc_app_dec(note, nl, ncap, g_v92_probe ? 1 : 0);
            sc_app(note, nl, ncap, "\n");
            note[nl] = 0;
            ssize_t u = write(g_sc_log_fd, note, nl);
            (void)u;
        }
    }

    // v64: arm the synchronous-fault witness for the CM guest
    // (see segvw block above). Installed before the filter so the
    // handlers are in place long before any guest library loads.
    if (g_sc_fault_witness &&
        sc_streq(g_sc_guest_pkg,
                 "com.greenpoint.android.mc10086.activity")) {
        segvw_install();
    } else if (sc_streq(g_sc_guest_pkg,
                        "com.greenpoint.android.mc10086.activity")) {
        LOGI("seccomp-diag: guest fault witness disabled (v106)");
    }

    // The supervisor thread starts BEFORE any filter exists, so
    // its own creation cannot be trapped; it waits for the mode.
    g_sc_mode = 0;
    {
        pthread_t th;
        if (pthread_create(&th, nullptr, sc_supervisor_thread,
                           nullptr) == 0) {
            pthread_detach(th);
        }
    }
    const bool watch_signals = g_sc_fault_witness;
    long lfd = g_v92_probe ? sc_install_filter_ex_v92(true, watch_signals)
                           : g_v91_probe ? sc_install_filter_ex_v91(true, watch_signals)
                           : g_v89_syscall ? sc_install_filter_ex_v89(true, watch_signals)
                                           : sc_install_filter_ex(true, watch_signals);
    if (lfd < 0) {
        // Retry without TSYNC (covers the calling thread and all
        // threads created afterwards, which includes the guest's).
        lfd = g_v92_probe ? sc_install_filter_ex_v92(true, watch_signals, false)
                          : g_v91_probe ? sc_install_filter_ex_v91(true, watch_signals, false)
                          : g_v89_syscall
                          ? sc_install_filter_ex_v89(true, watch_signals, false)
                          : sc_install_filter_ex(true, watch_signals, false);
    }
    if (lfd >= 0) {
        g_sc_listener_fd = static_cast<int>(lfd);
        g_sc_armed = 1;
        g_sc_mode = 1;
        LOGI("seccomp-diag: armed (USER_NOTIF), log=%s modules=%d",
             log_path, g_sc_module_count);
        if (g_v89_syscall) {
            LOGI("seccomp-diag: v89 syscall probe armed");
        }
        if (g_v91_probe) {
            LOGI("seccomp-diag: v91 pread+snap probe armed");
        }
        if (g_v92_probe) {
            LOGI("seccomp-diag: v92 pread+maps+syscall probe armed");
        }
        return 0;
    }
    // Fallback: RET_TRAP + SIGSYS handler, WITHOUT the signal
    // numbers (trapping rt_sigprocmask kills newborn threads whose
    // start path restores the signal mask while SIGSYS is blocked).
    // v89 never arms in TRAP mode: the v89 builder is NOTIF-only by
    // design (v18: SIGSYS on hot syscalls can force-kill threads).
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sc_handle;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSYS, &sa, &g_sc_prev_action);
    if (sc_install_filter_ex(false, false) != 0) {
        g_sc_mode = 3;
        return -1;
    }
    g_sc_armed = 1;
    g_sc_mode = 2;
    LOGI("seccomp-diag: armed (TRAP fallback), log=%s modules=%d",
         log_path, g_sc_module_count);
    return 0;
#endif
}

}  // namespace

/**
 * Arm the seccomp raw-syscall diagnostic in this (guest stub)
 * process. MUST match Kotlin: nativeArmSeccompDiag(logPath: String)
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeArmSeccompDiag(
    JNIEnv* env, jobject thiz, jstring logPath)
{
    (void)thiz;
    const char* p = env->GetStringUTFChars(logPath, nullptr);
    if (p) {
        int rc = sc_arm(p);
        LOGI("seccomp-diag: arm rc=%d", rc);
        env->ReleaseStringUTFChars(logPath, p);
    }
}

/**
 * v148: drain the failed-connect / failed-DNS ring as one string.
 * MUST match Kotlin: nativeDumpConnectProbe(): String?
 * Returns null when no new events since the last drain. Runs outside
 * any hook body, so snprintf/String building here is safe.
 */
JNIEXPORT jstring JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeDumpConnectProbe(
    JNIEnv* env, jobject thiz)
{
    (void)thiz;
    int head = g_v148_ring.head();
    int upto = g_v148_ring.drained();
    if (head <= upto) {
        return nullptr;
    }
    std::string out;
    char line[320];
    for (int i = upto; i < head && i < kV148Cap; ++i) {
        if (!g_v148_ring.ready(i)) {
            continue;
        }
        const V148Event& ev = g_v148_ring.slot(i);
        if (ev.kind == 0) {
            snprintf(line, sizeof(line),
                     "v148 connect-fail wall_ms=%lld ip=%s port=%u "
                     "errno=%d\n",
                     (long long)ev.wall_ms, ev.ip,
                     (unsigned)ev.port, ev.err);
        } else {
            snprintf(line, sizeof(line),
                     "v148 gai-fail wall_ms=%lld host=%s eai=%d\n",
                     (long long)ev.wall_ms, ev.host, ev.err);
        }
        out += line;
    }
    g_v148_ring.set_drained(head);
    if (g_v148_ring.overflowed()) {
        char cap[64];
        snprintf(cap, sizeof(cap), "v148 CAPPED head=%d\n", head);
        out += cap;
    }
    if (out.empty()) {
        return nullptr;
    }
    return env->NewStringUTF(out.c_str());
}

/**
 * Override a system property at native level.
 * MUST match Kotlin: nativeSpoofSystemProperty(key: String, value: String)
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeSpoofSystemProperty(
    JNIEnv* env, jobject thiz, jstring key, jstring value)
{
    (void)thiz;
    const char* k = env->GetStringUTFChars(key, nullptr);
    const char* v = env->GetStringUTFChars(value, nullptr);

    if (k && v) {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_property_spoofs[std::string(k)] = std::string(v);
        LOGI("Property spoof set: %s -> %s", k, v);
    }

    if (k) env->ReleaseStringUTFChars(key, k);
    if (v) env->ReleaseStringUTFChars(value, v);
}

/**
 * Hide a path at native level (return ENOENT on access).
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeHidePath(
    JNIEnv* env, jobject thiz, jstring path)
{
    (void)thiz;
    const char* p = env->GetStringUTFChars(path, nullptr);
    if (p) {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_hidden_paths.insert(std::string(p));
        LOGD("Path hidden: %s", p);
        env->ReleaseStringUTFChars(path, p);
    }
}

/**
 * Unhide a path at native level.
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeUnhidePath(
    JNIEnv* env, jobject thiz, jstring path)
{
    (void)thiz;
    const char* p = env->GetStringUTFChars(path, nullptr);
    if (p) {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_hidden_paths.erase(std::string(p));
        LOGD("Path unhidden: %s", p);
        env->ReleaseStringUTFChars(path, p);
    }
}

/**
 * Clean up all native hooks and state.
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeCleanup(
    JNIEnv* env, jobject thiz)
{
    (void)env; (void)thiz;
    std::lock_guard<std::mutex> lock(g_mutex);
    g_path_redirects.clear();
    g_property_spoofs.clear();
    g_hidden_paths.clear();
    g_spoofed_pid = -1;
    g_spoofed_package_name.clear();
    g_host_data_prefix.clear();
    g_virtual_data_root.clear();
    // Note: GOT patches remain in place but do nothing without redirect rules
    LOGI("Native hook state cleaned up");
}

/**
 * Set the host data directory prefix.
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeSetHostDataPrefix(
    JNIEnv* env, jobject thiz, jstring prefix)
{
    (void)thiz;
    const char* p = env->GetStringUTFChars(prefix, nullptr);
    if (p) {
        g_host_data_prefix = std::string(p);
        env->ReleaseStringUTFChars(prefix, p);
        LOGI("Host data prefix: %s", g_host_data_prefix.c_str());
    }
}

/**
 * Set the virtual data root directory.
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeSetVirtualDataRoot(
    JNIEnv* env, jobject thiz, jstring root)
{
    (void)thiz;
    const char* r = env->GetStringUTFChars(root, nullptr);
    if (r) {
        g_virtual_data_root = std::string(r);
        env->ReleaseStringUTFChars(root, r);
        LOGI("Virtual data root: %s", g_virtual_data_root.c_str());
    }
}

/**
 * Get the current redirect count (for debugging).
 */
JNIEXPORT jint JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeGetRedirectCount(
    JNIEnv* env, jobject thiz)
{
    (void)env; (void)thiz;
    return static_cast<jint>(g_path_redirects.size());
}

/**
 * Get the current property spoof count (for debugging).
 */
JNIEXPORT jint JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeGetPropertySpoofCount(
    JNIEnv* env, jobject thiz)
{
    (void)env; (void)thiz;
    return static_cast<jint>(g_property_spoofs.size());
}

/**
 * Check if the native engine is initialized.
 */
JNIEXPORT jboolean JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeIsInitialized(
    JNIEnv* env, jobject thiz)
{
    (void)env; (void)thiz;
    return g_initialized ? JNI_TRUE : JNI_FALSE;
}

// ==================== Runtime.nativeLoad Hook ====================
//
// Jiagu/360-protected apps call Runtime.load0() which delegates to
// Runtime.nativeLoad(String filename, ClassLoader loader, Class caller).
// In the virtual environment, the "caller" Class argument becomes null
// because Jiagu's native code calls System.loadLibrary via JNI reflection
// from a thread where the caller class cannot be resolved.
//
// ART's CheckJNI mode then calls GetObjectArrayElement on NULL (the
// ProtectionDomain array derived from the null caller) → SIGABRT.
//
// Fix: Hook Runtime.nativeLoad at JNI registration level via RegisterNatives.
// If caller==null, synthesize a non-null Class from the classLoader or use
// java.lang.Runtime as a fallback caller.

// Original native implementation saved via method registration replacement
static void* g_orig_nativeLoad_fn = nullptr;

// Type alias matching ART's native signature for Runtime.nativeLoad
// static jni: (JNIEnv*, jclass, jstring filename, jobject classLoader, jclass caller) -> jstring
typedef jstring (*NativeLoadFn)(JNIEnv*, jclass, jstring, jobject, jclass);

static jstring hooked_nativeLoad(JNIEnv* env, jclass runtimeClass,
                                  jstring filename, jobject classLoader, jclass caller) {
    if (caller == nullptr) {
        LOGI("Runtime.nativeLoad intercepted with null caller — fixing");

        // Strategy 1: Derive a class from the classLoader
        if (classLoader != nullptr) {
            // Try ClassLoader.loadClass("java.lang.Object") to get a valid Class
            jclass clsLoaderClass = env->GetObjectClass(classLoader);
            if (clsLoaderClass != nullptr) {
                jmethodID loadClassMethod = env->GetMethodID(
                    clsLoaderClass, "loadClass",
                    "(Ljava/lang/String;)Ljava/lang/Class;");
                if (loadClassMethod != nullptr) {
                    jstring objClassName = env->NewStringUTF("java.lang.Object");
                    if (objClassName != nullptr) {
                        // Clear any pending exception before calling loadClass
                        if (env->ExceptionCheck()) env->ExceptionClear();

                        jobject loadedClass = env->CallObjectMethod(
                            classLoader, loadClassMethod, objClassName);
                        env->DeleteLocalRef(objClassName);

                        if (env->ExceptionCheck()) {
                            env->ExceptionClear();
                        } else if (loadedClass != nullptr) {
                            caller = static_cast<jclass>(loadedClass);
                            LOGI("Runtime.nativeLoad: fixed null caller via classLoader → java.lang.Object");
                        }
                    }
                }
                env->DeleteLocalRef(clsLoaderClass);
            }
        }

        // Strategy 2: Fallback — use java.lang.Runtime itself as the caller
        if (caller == nullptr) {
            caller = runtimeClass;
            LOGI("Runtime.nativeLoad: fixed null caller → java.lang.Runtime (fallback)");
        }
    }

    // Call original implementation
    if (g_orig_nativeLoad_fn != nullptr) {
        jstring result = ((NativeLoadFn)g_orig_nativeLoad_fn)(
            env, runtimeClass, filename, classLoader, caller);
        // 加载可能带来新库（如壳的 libDexHelper.so）。这里原先是**全量** patch：
        // 每次 System.loadLibrary 都遍历一遍全部库，实测探针启动期就贡献 18 趟
        // late_passes（真正的 dirty 只有 0 趟，sync_locked=0）。
        // 改为与 dlopen 路径一致的**同步单库**；定位失败也无妨，后续 dlopen/pass 会补。
        if (filename != nullptr) {
            const char* cname = env->GetStringUTFChars(filename, nullptr);
            if (cname != nullptr) {
                patch_just_loaded(cname);
                env->ReleaseStringUTFChars(filename, cname);
            }
        }
        return result;
    }

    // If we somehow don't have the original, try dlsym as last resort
    LOGE("Runtime.nativeLoad: no original function pointer — cannot forward call");
    return nullptr;
}

/**
 * Install the Runtime.nativeLoad hook using RegisterNatives.
 *
 * Approach:
 * 1. Find java.lang.Runtime class
 * 2. Save original nativeLoad function pointer via GetMethodID + JNI internal lookup
 * 3. Register our hooked version via RegisterNatives
 */
static bool installNativeLoadHook(JNIEnv* env) {
    // Find java.lang.Runtime
    jclass runtimeClass = env->FindClass("java/lang/Runtime");
    if (runtimeClass == nullptr) {
        LOGE("installNativeLoadHook: cannot find java/lang/Runtime");
        if (env->ExceptionCheck()) env->ExceptionClear();
        return false;
    }

    // Try to get the original native function pointer from libart.so
    // The symbol name varies by ART version but we try the common ones
    void* libart = dlopen("libart.so", RTLD_NOLOAD);
    if (libart == nullptr) {
        LOGW("installNativeLoadHook: libart.so not found via RTLD_NOLOAD, trying dlopen");
        libart = dlopen("libart.so", RTLD_NOW);
    }

    if (libart != nullptr) {
        // ART internal symbol for Runtime_nativeLoad (static JNI method)
        // Try multiple symbol names as it varies across Android versions
        const char* symbols[] = {
            "_ZN3artL18Runtime_nativeLoadEP7_JNIEnvP7_jclassP8_jstringP8_jobjectS5_",
            "Runtime_nativeLoad",
            nullptr
        };

        for (int i = 0; symbols[i] != nullptr; i++) {
            g_orig_nativeLoad_fn = dlsym(libart, symbols[i]);
            if (g_orig_nativeLoad_fn != nullptr) {
                LOGI("installNativeLoadHook: found original at symbol '%s'", symbols[i]);
                break;
            }
        }
    }

    if (g_orig_nativeLoad_fn == nullptr) {
        // Fallback: use env->GetMethodID to verify the method exists,
        // then rely on RegisterNatives to stash the original internally.
        // We'll use a JNI trick: register, then we ARE the native now.
        // To call original, we need the old function pointer.
        // Without it, we try a different approach — call doLoad on Runtime directly.

        // Try using JNI GetStaticMethodID to verify method exists
        jmethodID nativeLoadMethod = env->GetStaticMethodID(
            runtimeClass, "nativeLoad",
            "(Ljava/lang/String;Ljava/lang/ClassLoader;Ljava/lang/Class;)Ljava/lang/String;");
        if (nativeLoadMethod == nullptr) {
            LOGE("installNativeLoadHook: Runtime.nativeLoad method not found");
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(runtimeClass);
            return false;
        }

        // Without the original symbol, we can still hook but won't be able to forward.
        // Use a wrapper approach: save the method ID and call via JNI CallStatic
        // But this would recursively call our hook... So we MUST have the original.
        LOGE("installNativeLoadHook: cannot find original native symbol in libart.so");
        env->DeleteLocalRef(runtimeClass);
        return false;
    }

    // Register our hooked version
    JNINativeMethod methods[] = {
        {
            const_cast<char*>("nativeLoad"),
            const_cast<char*>("(Ljava/lang/String;Ljava/lang/ClassLoader;Ljava/lang/Class;)Ljava/lang/String;"),
            reinterpret_cast<void*>(hooked_nativeLoad)
        }
    };

    jint result = env->RegisterNatives(runtimeClass, methods, 1);
    env->DeleteLocalRef(runtimeClass);

    if (result != JNI_OK) {
        LOGE("installNativeLoadHook: RegisterNatives failed with code %d", result);
        g_orig_nativeLoad_fn = nullptr;
        return false;
    }

    LOGI("installNativeLoadHook: SUCCESS — Runtime.nativeLoad hooked via RegisterNatives");
    return true;
}

/**
 * JNI bridge for NativeHookBridge.nativeInstallRuntimeLoadHook()
 */
JNIEXPORT jboolean JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeInstallRuntimeLoadHook(
    JNIEnv* env, jobject thiz)
{
    (void)thiz;
    return installNativeLoadHook(env) ? JNI_TRUE : JNI_FALSE;
}

// ==================== Java 层文件 I/O 重定向（v141） ====================
//
// 为什么需要：Java 层的 File/FileInputStream/FileOutputStream 最终都落到
// libcore.io.Linux 的 **native** 方法（open/stat/access/...）。native GOT patch
// 只覆盖被 patch 的 so，**Java 层完全没有覆盖** —— 探针 W19 用 Java 写 /sdcard
// 得到 EPERM 就是证据。
//
// 这些是 native 方法，用 RegisterNatives 替换即可：不需要 ART hook，
// 也不 patch libart 的代码段（RegisterNatives 是 ART 公开的 JNI API）。
//
// 安全边界（三层收敛）：
//   1) 只在 guest 进程安装 —— NativeHookBridge.initNativeHooks() 已在主进程 return；
//   2) translate=false 时只打日志、不改路径（空转验证，行为与原实现一致）；
//   3) 只有命中 redirect_path() 的路径才会被改写。
//
// 本版只接管 open/access 两个方法（面最小）；stat/lstat/readlink/unlink/...
// 留到空转验证通过后再逐个加。

static std::atomic<bool> g_java_io_translate{false};
static std::atomic<int> g_java_io_open_logs{0};
// v146：Java 层 open 的统计。guest 的 native 日志会被设备吞掉，
// 所以把关键计数暴露给 Kotlin，由 DebugTrace 落盘到 debug-trace.log。
static std::atomic<int> g_java_io_open_total{0};
/** 容器自身诊断文件的 open 次数（不计入 total，也不占日志配额）。 */
static std::atomic<int> g_java_io_diag_open{0};
static std::atomic<int> g_java_io_open_fail{0};
static std::atomic<int> g_java_io_translated{0};

/* Java 层文件系统（mkdir/unlink/rename/opendir）统计 */
static std::atomic<int> g_java_io_fs_total{0};
static std::atomic<int> g_java_io_fs_translated{0};
static std::atomic<int> g_java_io_fs_fail{0};

// ==================== v148：与 AOSP 语义等价所需的缓存引用 ====================
// 旧实现每次 open 都 FindClass + GetMethodID，且失败时抛 FileNotFoundException
// （AOSP 抛 ErrnoException）—— 这会让 catch(ErrnoException) 的调用者走错分支，
// 实测导致 Via 完全不可交互。这里改为：引用缓存 + 异常类型对齐 + EINTR 重试。
static jclass g_fd_class = nullptr;
static jmethodID g_fd_ctor = nullptr;
static jmethodID g_fd_set_int = nullptr;
static jclass g_errno_class = nullptr;
static jmethodID g_errno_ctor = nullptr;
static jclass g_nfe_class = nullptr;
static jmethodID g_nfe_ctor = nullptr;
static std::atomic<bool> g_java_io_refs_ready{false};

/** 解析并缓存 FileDescriptor / ErrnoException 的构造器（只做一次）。 */
/*
 * 解析类：先用 FindClass，失败再用 Class.forName 走 boot ClassLoader。
 *
 * 为什么需要：libcore.io.ErrnoException 是 boot classpath 上的隐藏类。
 * 本 JNI 库的 FindClass 会从「调用它的类」的 ClassLoader 查找；
 * 在 v81-apk-watch 这类自建线程里调用时可能拿不到 -> 返回 nullptr
 * -> 之后抛不出 ErrnoException -> 退回 FileNotFoundException
 * -> File.exists() 的 UnixFileSystem.checkAccess 只 catch ErrnoException
 * -> 异常逃逸 -> 线程 FATAL（v147 的真实根因，比当时记录的更准确）。
 */
static jclass find_class_via_forname(JNIEnv* env, const char* slashName) {
    jclass local = env->FindClass(slashName);
    if (local != nullptr) return local;
    if (env->ExceptionCheck()) env->ExceptionClear();

    // Class.forName 用调用者(Class 本身, boot loader)的 ClassLoader -> 能拿到 boot classpath 类
    jclass classCls = env->FindClass("java/lang/Class");
    if (classCls == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }
    jmethodID forName = env->GetStaticMethodID(
        classCls, "forName", "(Ljava/lang/String;)Ljava/lang/Class;");
    if (forName == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(classCls);
        return nullptr;
    }
    std::string dotted(slashName);
    for (auto& c : dotted) if (c == '/') c = '.';
    jstring jname = env->NewStringUTF(dotted.c_str());
    jobject cls = env->CallStaticObjectMethod(classCls, forName, jname);
    env->DeleteLocalRef(jname);
    env->DeleteLocalRef(classCls);
    if (env->ExceptionCheck()) env->ExceptionClear();
    return static_cast<jclass>(cls);
}

static bool java_io_refs(JNIEnv* env) {
    if (g_java_io_refs_ready.load()) return true;

    if (g_fd_class == nullptr) {
        jclass local = env->FindClass("java/io/FileDescriptor");
        if (local != nullptr) {
            g_fd_class = static_cast<jclass>(env->NewGlobalRef(local));
            env->DeleteLocalRef(local);
            if (g_fd_class != nullptr) {
                g_fd_ctor = env->GetMethodID(g_fd_class, "<init>", "()V");
                g_fd_set_int = env->GetMethodID(g_fd_class, "setInt$", "(I)V");
            }
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }

    if (g_errno_class == nullptr) {
        // 关键：现代 Android 的 ErrnoException 在 android.system 包，不是 libcore.io！
        // 实测设备 dex：Class descriptor = 'Landroid/system/ErrnoException;'
        //                flags = PUBLIC FINAL, <init>(String,int)
        // 从 v141 到上一版，这里一直写的是 libcore/io/ErrnoException -> 永远拿不到
        // -> 永远 fallback 到 FileNotFoundException -> File.exists() 的
        //    UnixFileSystem.checkAccess（只 catch ErrnoException）捕获不到 -> FATAL。
        // 这是 v147 以来"开了 javaIo 就崩"的最终根因。
        jclass local = find_class_via_forname(env, "android/system/ErrnoException");
        if (local == nullptr) {
            // 兼容旧版本（Android 8 及更早用 libcore.io.ErrnoException）
            local = find_class_via_forname(env, "libcore/io/ErrnoException");
        }
        if (local != nullptr) {
            g_errno_class = static_cast<jclass>(env->NewGlobalRef(local));
            env->DeleteLocalRef(local);
            if (g_errno_class != nullptr) {
                // ErrnoException(String functionName, int errno)
                g_errno_ctor = env->GetMethodID(
                    g_errno_class, "<init>", "(Ljava/lang/String;I)V");
            }
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }

    // 兜底：ErrnoException 拿不到时退回 FileNotFoundException，绝不让 hook 变成崩溃源
    if (g_nfe_class == nullptr) {
        jclass local = env->FindClass("java/io/FileNotFoundException");
        if (local != nullptr) {
            g_nfe_class = static_cast<jclass>(env->NewGlobalRef(local));
            env->DeleteLocalRef(local);
            if (g_nfe_class != nullptr) {
                g_nfe_ctor = env->GetMethodID(g_nfe_class, "<init>", "(Ljava/lang/String;)V");
            }
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }

    // 关键：必须把 ErrnoException 也算进 ok。否则它解析失败时 refs_ready 仍会被置 true，
    // 之后永远 fallback 到 FileNotFoundException -> File.exists() 的 checkAccess 捕获不到 -> 崩溃。
    bool ok = (g_fd_class != nullptr && g_fd_ctor != nullptr && g_fd_set_int != nullptr &&
               g_errno_class != nullptr && g_errno_ctor != nullptr);
    if (ok) g_java_io_refs_ready.store(true);
    return ok;
}

/** v148：抛 libcore.io.ErrnoException（AOSP 行为）；拿不到则退回 FileNotFoundException。 */
static void java_io_throw_errno(JNIEnv* env, const char* functionName, int err,
                                const char* path) {
    java_io_refs(env);
    if (g_errno_class != nullptr && g_errno_ctor != nullptr) {
        jstring name = env->NewStringUTF(functionName);
        jobject exc = env->NewObject(g_errno_class, g_errno_ctor, name, err);
        env->DeleteLocalRef(name);
        if (exc != nullptr) {
            env->Throw(static_cast<jthrowable>(exc));
            env->DeleteLocalRef(exc);
            return;
        }
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
    // ===== 只允许抛 ErrnoException（AOSP 语义） =====
    // 绝不抛 FileNotFoundException：UnixFileSystem.checkAccess 只 catch ErrnoException，
    // 别的异常会直接逃逸，把 File.exists() 的调用线程打成 FATAL。
    // 万一 ErrnoException 仍然拿不到，宁可不抛（调用方看到失败值），也不要抛错类型。
    LOGI("java_io_throw_errno: ErrnoException unavailable (errno=%d path=%s)",
         err, path == nullptr ? "" : path);
}

static void java_io_record(const char* op, const char* path, int err, int flags) {
    std::lock_guard<std::mutex> guard(g_java_io_recent_mu);
    JavaIoRecord& r = g_java_io_recent_ring.next(nullptr);
    snprintf(r.path, sizeof(r.path), "%s", path == nullptr ? "" : path);
    snprintf(r.op, sizeof(r.op), "%s", op == nullptr ? "?" : op);
    r.err = err;
    r.flags = flags;
}

/** 构造 FileDescriptor（用缓存的 jmethodID） */
static jobject java_io_make_fd(JNIEnv* env, int fd) {
    if (!java_io_refs(env)) return nullptr;
    jobject obj = env->NewObject(g_fd_class, g_fd_ctor);
    if (obj != nullptr) {
        env->CallVoidMethod(obj, g_fd_set_int, fd);
    }
    return obj;
}

/** 把 jstring 路径解析成真实路径；*translated 标记是否命中规则 */
static void java_io_resolve(JNIEnv* env, jstring path, std::string* out,
                            bool* translated) {
    *translated = false;
    const char* raw = env->GetStringUTFChars(path, nullptr);
    if (raw == nullptr) {
        out->clear();
        return;
    }
    if (g_java_io_translate.load()) {
        std::string redirected = redirect_path(raw);
        if (!redirected.empty()) {
            g_java_io_translated.fetch_add(1);
            *out = redirected;
            *translated = true;
        } else {
            *out = raw;
        }
    } else {
        *out = raw;
    }
    env->ReleaseStringUTFChars(path, raw);
}

/* 前置声明：open/access 定义在本文件较早位置，而 java_io_throw_npe 定义在后面 */
static void java_io_throw_npe(JNIEnv* env, const char* msg);  // java_io_throw_npe_forward

/* 前置声明：定义在文件更下方，open 的日志过滤会用到 */
static bool is_container_diag_path(const std::string& p);  // is_container_diag_path_forward

static jobject hooked_java_linux_open(JNIEnv* env, jclass, jstring path,
                                      jint flags, jint mode) {
    if (path == nullptr) {
        // AOSP 抛 NullPointerException；绝不能返回 null ——
        // IoUtils.canOpenReadOnly 会对返回值调 Os.close()，close(null) 在
        // BlockGuardOs 里触发 fd.isSocket$() -> NPE -> FATAL EXCEPTION: main。
        java_io_throw_npe(env, "open: path == null");
        return nullptr;
    }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) {
        // 同上：必须抛 ErrnoException 让调用方 catch，而不是返回 null
        java_io_throw_errno(env, "open", EINVAL, "");
        return nullptr;
    }

    // 容器自己的诊断文件：单独计数，既不计入 total（否则指标里混入日志自身写入），
    // 也不占日志配额（否则会把真正想看的 guest 访问挤掉）
    if (is_container_diag_path(real)) {
        g_java_io_diag_open.fetch_add(1);
    } else {
        g_java_io_open_total.fetch_add(1);
        int n = ++g_java_io_open_logs;
        if (n <= 200) {
            LOGI("JavaIo open%s: %s (flags=0x%x)",
                 translated ? " [xlat]" : "", real.c_str(),
                 static_cast<unsigned>(flags));
        }
    }

    // v148：与 AOSP 一致 —— EINTR 重试
    int fd;
    do {
        fd = ::open(real.c_str(), flags, mode);
    } while (fd == -1 && errno == EINTR);

    if (fd == -1) {
        int err = errno;
        g_java_io_open_fail.fetch_add(1);
        java_io_record("open", real.c_str(), err, flags);
        // v148：抛 ErrnoException（AOSP 行为），而不是 FileNotFoundException
        java_io_throw_errno(env, "open", err, real.c_str());
        return nullptr;
    }
    if (translated) {
        java_io_record("open", real.c_str(), 0, flags);
    }
    return java_io_make_fd(env, fd);
}

static jboolean hooked_java_linux_access(JNIEnv* env, jclass, jstring path, jint mode) {
    if (path == nullptr) {
        java_io_throw_npe(env, "access: path == null");
        return JNI_FALSE;
    }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) {
        java_io_throw_errno(env, "access", EINVAL, "");
        return JNI_FALSE;
    }

    int rc;
    do {
        rc = ::access(real.c_str(), mode);
    } while (rc == -1 && errno == EINTR);

    if (rc == -1) {
        int err = errno;
        if (translated) {
            java_io_record("access", real.c_str(), err, mode);
        }
        // v148：AOSP 的 Linux.access 失败时抛 ErrnoException（不是返回 false）
        java_io_throw_errno(env, "access", err, real.c_str());
        return JNI_FALSE;
    }
    return JNI_TRUE;
}
/*
 * 让 Java 层 hook 自己拿到真实函数指针。
 *
 * 为什么需要：install_java_io_hooks 在 initNativeHooks 的 Phase 1 执行，
 * 而 real_* 由 install_plt_hooks（Phase 2）填充 —— 时序上 Java hook 更早，
 * 此刻 real_mkdir/unlink/rename/opendir 全是 nullptr。
 * 原来靠 ::mkdir 直调 libc 兜底；但那依赖「自己的库不被 GOT patch」这一前提
 * （install_hooks_callback 用 strstr(name, "libnextvm") 跳过）。
 * 库名一变，::mkdir 就会调到 hooked_mkdir，而那时 real_mkdir 仍为 null -> ENOSYS。
 * 这里显式 dlsym，让 Java 层 hook 不依赖那个前提。
 */
static void java_io_ensure_real() {
    if (real_mkdir == nullptr) real_mkdir = (orig_mkdir_t)dlsym(RTLD_DEFAULT, "mkdir");
    if (real_unlink == nullptr) real_unlink = (orig_unlink_t)dlsym(RTLD_DEFAULT, "unlink");
    if (real_rename == nullptr) real_rename = (orig_rename_t)dlsym(RTLD_DEFAULT, "rename");
    if (real_opendir == nullptr) real_opendir = (orig_opendir_t)dlsym(RTLD_DEFAULT, "opendir");
}


/*
 * ===== Java 层文件系统写/列举的唯一覆盖点 =====
 *
 * 为什么必须在这里：native GOT patch 只作用于应用自己的 .so；
 * File.mkdirs()/listFiles()/renameTo()/delete() 走 libjavacore.so -> libc，
 * 属于系统库，被 NS_HOOK_SYSTEM_LIBS=0 排除。
 *
 * 语义严格对齐 AOSP（v147 在异常类型上翻车，导致 Via 不可交互）：
 *   mkdir(String,int) -> void      失败抛 ErrnoException
 *   unlink(String)    -> void      失败抛 ErrnoException
 *   rename(String,String) -> void  失败抛 ErrnoException
 *   opendir(String)   -> long(DIR*) 失败抛 ErrnoException
 * EINTR 重试；path == null 抛 NullPointerException。
 */

/*
 * 抛 java.io.IOException —— AOSP 的 UnixFileSystem 里有两处会抛它：
 *   canonicalize0          失败 -> JNU_ThrowIOExceptionWithLastError(env, "Bad pathname")
 *   createFileExclusively0 非 EEXIST 失败 / close 失败 -> JNU_ThrowIOExceptionWithLastError
 * 注意：这些方法**返回 boolean**，但 AOSP 在部分失败路径上**同时抛 IOException**。
 */
static void java_io_throw_ioexception(JNIEnv* env, const char* path, int err) {
    jclass cls = find_class_via_forname(env, "java/io/IOException");
    if (cls == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return;
    }
    const char* reason = (err != 0) ? strerror(err) : nullptr;
    std::string msg;
    if (path != nullptr) msg.append(path);
    if (reason != nullptr) {
        if (!msg.empty()) msg.append(": ");
        msg.append(reason);
    }
    jmethodID ctor = env->GetMethodID(cls, "<init>", "(Ljava/lang/String;)V");
    if (ctor != nullptr) {
        jstring jmsg = env->NewStringUTF(msg.c_str());
        jobject exc = env->NewObject(cls, ctor, jmsg);
        if (jmsg != nullptr) env->DeleteLocalRef(jmsg);
        if (exc != nullptr) {
            env->Throw(static_cast<jthrowable>(exc));
            env->DeleteLocalRef(exc);
        }
    } else if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(cls);
}


static void java_io_throw_npe(JNIEnv* env, const char* msg) {
    jclass npe = env->FindClass("java/lang/NullPointerException");
    if (npe != nullptr) {
        env->ThrowNew(npe, msg);
        env->DeleteLocalRef(npe);
    }
}

static void hooked_java_linux_mkdir(JNIEnv* env, jclass, jstring path, jint mode) {
    if (path == nullptr) { java_io_throw_npe(env, "path == null"); return; }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) return;
    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);
    int r;
    do {
        r = (real_mkdir != nullptr) ? real_mkdir(real.c_str(), static_cast<mode_t>(mode))
                                    : ::mkdir(real.c_str(), static_cast<mode_t>(mode));
    } while (r == -1 && errno == EINTR);
    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("mkdir", real.c_str(), err, mode);
        java_io_throw_errno(env, "mkdir", err, real.c_str());
    }
}

static void hooked_java_linux_unlink(JNIEnv* env, jclass, jstring path) {
    if (path == nullptr) { java_io_throw_npe(env, "pathname == null"); return; }
    std::string real;
    bool translated = false;
    java_io_resolve(env, path, &real, &translated);
    if (real.empty()) return;
    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);
    int r;
    do {
        r = (real_unlink != nullptr) ? real_unlink(real.c_str()) : ::unlink(real.c_str());
    } while (r == -1 && errno == EINTR);
    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("unlink", real.c_str(), err, 0);
        java_io_throw_errno(env, "unlink", err, real.c_str());
    }
}

static void hooked_java_linux_rename(JNIEnv* env, jclass, jstring oldPath, jstring newPath) {
    if (oldPath == nullptr || newPath == nullptr) {
        java_io_throw_npe(env, "oldPath/newPath == null");
        return;
    }
    std::string realOld, realNew;
    bool tOld = false, tNew = false;
    java_io_resolve(env, oldPath, &realOld, &tOld);
    java_io_resolve(env, newPath, &realNew, &tNew);
    if (realOld.empty() || realNew.empty()) return;
    g_java_io_fs_total.fetch_add(1);
    if (tOld || tNew) g_java_io_fs_translated.fetch_add(1);
    int r;
    do {
        r = (real_rename != nullptr) ? real_rename(realOld.c_str(), realNew.c_str())
                                     : ::rename(realOld.c_str(), realNew.c_str());
    } while (r == -1 && errno == EINTR);
    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("rename", realOld.c_str(), err, 0);
        java_io_throw_errno(env, "rename", err, realOld.c_str());
    }
}

/*
 * ===== java.io.UnixFileSystem 的 native 方法（File 的真正底层） =====
 *
 * 实测（dexdump 设备上的 core-oj.jar）：
 *   UnixFileSystem.list0(File)                  NATIVE -> File.listFiles()
 *   UnixFileSystem.createDirectory0(File)       NATIVE -> File.mkdir/mkdirs
 *   UnixFileSystem.createFileExclusively0(String) NATIVE -> File.createNewFile
 *
 * 也就是说 File 的关键操作**不经过 libcore.io.Linux**，而是直接调这几个 native 方法。
 * 只 hook Linux 覆盖不到 File.listFiles()/mkdirs()，这正是"存了但看不到"的原因。
 *
 * 签名与语义照 AOSP：
 *   private native String[] list0(File file);
 *   private native boolean createDirectory0(File file);
 *   private native boolean createFileExclusively0(String path);
 * 都是"失败返回 false/null"，不抛异常（与 Linux.* 的 ErrnoException 语义不同）。
 */

/* 取 File 的路径字符串（File.getPath()），调用方负责 DeleteLocalRef */
/*
 * 容器自己的诊断日志文件：DebugTrace / Diagnostics / Breadcrumb 都写在
 * <containerDataDir>/files/ 下。guest 进程里这些文件同样会被 hooked_java_linux_open
 * 与 hooked_ufs_list0 拦到，且写入频率极高（每次 DebugTrace.detail 都 open 一次）。
 *
 * 不排除它们的话，前 200 条 hook 日志会被 debug-trace.log 占满，
 * 真正想看的 guest 文件访问反而看不到 —— 实测过：整页都是
 * `JavaIo open: .../debug-trace.log (flags=0x441)`。
 */
static bool marker_list_hit(const std::string& p, const char* const* arr, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        const char* m = arr[i];
        if (m != nullptr && p.find(m) != std::string::npos) return true;
    }
    return false;
}

static bool is_container_diag_path(const std::string& p) {
    return marker_list_hit(p, kDiagMarkersShared, sizeof(kDiagMarkersShared) / sizeof(kDiagMarkersShared[0])) ||
           marker_list_hit(p, kDiagMarkersKotlinOnly, sizeof(kDiagMarkersKotlinOnly) / sizeof(kDiagMarkersKotlinOnly[0])) ||
           marker_list_hit(p, kDiagMarkersCppOnly, sizeof(kDiagMarkersCppOnly) / sizeof(kDiagMarkersCppOnly[0]));
}

static jstring ufs_get_path(JNIEnv* env, jobject file) {
    if (file == nullptr) return nullptr;
    jclass fileCls = env->GetObjectClass(file);
    if (fileCls == nullptr) return nullptr;
    jmethodID getPath = env->GetMethodID(fileCls, "getPath", "()Ljava/lang/String;");
    env->DeleteLocalRef(fileCls);
    if (getPath == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }
    jstring p = static_cast<jstring>(env->CallObjectMethod(file, getPath));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return nullptr; }
    return p;
}

/* File.listFiles() 的底层：列目录，返回文件名数组（不含路径） */
/*
 * 构造 android.system.StructStat —— AOSP 用 13 参数版本：
 *   (JJIJIIJJLStructTimespec;LStructTimespec;LStructTimespec;JJ)V
 *   顺序：st_dev st_ino st_mode st_nlink st_uid st_gid st_rdev st_size
 *        atim mtim ctim st_blksize st_blocks
 *
 * 为什么必须有：File.length() -> UnixFileSystem.getLength -> Libcore.os.stat
 * 这条链在 Java 层只有 Linux.stat 一个 native 入口。不 hook 它，
 * stat 会落到宿主文件系统（沙箱里没有该文件）-> st_size = 0
 * -> 应用按「长度必须大于 0」过滤 -> 文件明明在，列表却是空的。
 */
static jobject java_io_make_struct_stat(JNIEnv* env, const struct stat& st) {
    jclass statCls = find_class_via_forname(env, "android/system/StructStat");
    if (statCls == nullptr) return nullptr;
    jmethodID statCtor = env->GetMethodID(
        statCls, "<init>",
        "(JJIJIIJJLandroid/system/StructTimespec;Landroid/system/StructTimespec;"
        "Landroid/system/StructTimespec;JJ)V");
    if (statCtor == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(statCls);
        return nullptr;
    }

    jclass tsCls = find_class_via_forname(env, "android/system/StructTimespec");
    jmethodID tsCtor = (tsCls != nullptr) ? env->GetMethodID(tsCls, "<init>", "(JJ)V") : nullptr;
    if (tsCtor == nullptr && env->ExceptionCheck()) env->ExceptionClear();

    jobject atim = nullptr, mtim = nullptr, ctim = nullptr;
    if (tsCls != nullptr && tsCtor != nullptr) {
        atim = env->NewObject(tsCls, tsCtor,
                              static_cast<jlong>(st.st_atim.tv_sec),
                              static_cast<jlong>(st.st_atim.tv_nsec));
        mtim = env->NewObject(tsCls, tsCtor,
                              static_cast<jlong>(st.st_mtim.tv_sec),
                              static_cast<jlong>(st.st_mtim.tv_nsec));
        ctim = env->NewObject(tsCls, tsCtor,
                              static_cast<jlong>(st.st_ctim.tv_sec),
                              static_cast<jlong>(st.st_ctim.tv_nsec));
    }

    jobject out = env->NewObject(
        statCls, statCtor,
        static_cast<jlong>(st.st_dev), static_cast<jlong>(st.st_ino),
        static_cast<jint>(st.st_mode), static_cast<jlong>(st.st_nlink),
        static_cast<jint>(st.st_uid), static_cast<jint>(st.st_gid),
        static_cast<jlong>(st.st_rdev), static_cast<jlong>(st.st_size),
        atim, mtim, ctim,
        static_cast<jlong>(st.st_blksize), static_cast<jlong>(st.st_blocks));

    if (atim != nullptr) env->DeleteLocalRef(atim);
    if (mtim != nullptr) env->DeleteLocalRef(mtim);
    if (ctim != nullptr) env->DeleteLocalRef(ctim);
    if (tsCls != nullptr) env->DeleteLocalRef(tsCls);
    env->DeleteLocalRef(statCls);
    return out;
}

/* Libcore.os.stat / lstat 的统一实现；followSymlink 区分两者。 */
static jobject java_io_stat_impl(JNIEnv* env, jstring jpath, int mode) {
    if (jpath == nullptr) {
        java_io_throw_npe(env, "path == null");
        return nullptr;
    }
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    if (real.empty()) {
        java_io_throw_errno(env, "stat", EINVAL, "");
        return nullptr;
    }

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct stat st;
    int r;
    do {
        if (mode == 0 && real_lstat != nullptr) {
            r = real_lstat(real.c_str(), &st);
        } else if (real_stat != nullptr) {
            r = real_stat(real.c_str(), &st);
        } else {
            r = ::stat(real.c_str(), &st);
        }
    } while (r == -1 && errno == EINTR);

    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("stat", real.c_str(), err, 0);
        java_io_throw_errno(env, "stat", err, real.c_str());
        return nullptr;
    }

    jobject obj = java_io_make_struct_stat(env, st);
    if (obj != nullptr) {
        LOGI("ufs-alias stat%s: %s -> size=%lld mode=0%o", translated ? " [xlat]" : "",
             real.c_str(), static_cast<long long>(st.st_size),
             static_cast<unsigned>(st.st_mode & 07777));
    } else {
        LOGE("stat: makeStructStat failed for %s", real.c_str());
    }
    return obj;
}

/* 从 java.io.FileDescriptor 取原始 fd（字段是 private int descriptor）。 */
static int java_io_get_fd(JNIEnv* env, jobject jfd) {
    if (jfd == nullptr) return -1;
    jclass cls = env->GetObjectClass(jfd);
    if (cls == nullptr) return -1;
    jfieldID fid = env->GetFieldID(cls, "descriptor", "I");
    if (fid == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(cls);
        return -1;
    }
    jint fd = env->GetIntField(jfd, fid);
    env->DeleteLocalRef(cls);
    return static_cast<int>(fd);
}

/*
 * Libcore.os.fstat(FileDescriptor) -> StructStat
 *
 * 为什么必须有：FileInputStream 构造时会 fstat 一次拿文件长度与类型
 * （IoUtils / IoBridge 的校验路径）。不 hook 它，fd 是沙箱里的 fd，
 * 但 fstat 本身不需要路径，所以不翻译也不会错 —— 真正的问题是
 * 有些调用方会先 stat 路径再 fstat 交叉验证。
 * 这里实现它是为了让「返回宿主形态路径」后整条链没有缺口。
 */
static jobject hooked_java_linux_fstat(JNIEnv* env, jclass, jobject jfd) {
    int fd = java_io_get_fd(env, jfd);
    if (fd < 0) {
        java_io_throw_errno(env, "fstat", EBADF, "");
        return nullptr;
    }
    g_java_io_fs_total.fetch_add(1);

    struct stat st;
    int r;
    do {
        r = ::fstat(fd, &st);
    } while (r == -1 && errno == EINTR);

    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("fstat", "(fd)", err, 0);
        java_io_throw_errno(env, "fstat", err, "");
        return nullptr;
    }
    jobject obj = java_io_make_struct_stat(env, st);
    if (obj != nullptr) {
        LOGI("ufs-alias fstat: fd=%d -> size=%lld mode=0%o", fd,
             static_cast<long long>(st.st_size),
             static_cast<unsigned>(st.st_mode & 07777));
    }
    return obj;
}

/*
 * UnixFileSystem.canonicalize0(String, boolean) -> String
 *
 * AOSP: 失败时 JNU_ThrowIOExceptionWithLastError(env, "Bad pathname")，不返回 null。
 * 这个方法是「返回宿主形态路径」的**前置条件**：
 * 若不 hook，getCanonicalPath() 会给出真实的沙箱绝对路径（/data/user/0/<宿主>/files/virtual/...），
 * 比现在的暴露更彻底。
 */
/*
 * 纯字符串层面的路径规范化：消除 "//"、"/./"、"/../"。
 * 不 touch 文件系统，所以对「实际不存在」的合成路径也能成功。
 *
 * 为什么需要它：合成路径（如 /storage/emulated/0/Android/data/<pkg>/files）
 * 在真机上不存在，realpath 必然失败。但 canonicalize0 的调用方（例如
 * StorageManager.fixupAppDir）只用结果做「路径去重 / 归属判断」，并不要求文件存在。
 * 因此这里返回「规范化后的合成路径」：看起来与 realpath 结果同形，实际不存在，
 * 且绝不把沙箱路径泄露出去。
 */
static std::string canonicalize_logically(const std::string& p) {
    if (p.empty() || p[0] != '/') return p;   // 相对路径原样返回
    std::vector<std::string> segs;
    size_t i = 1;
    while (i <= p.size()) {
        size_t j = p.find('/', i);
        std::string seg = p.substr(i, (j == std::string::npos ? p.size() : j) - i);
        if (seg == "." || seg.empty()) {
            // 跳过
        } else if (seg == "..") {
            if (!segs.empty()) segs.pop_back();
        } else {
            segs.push_back(seg);
        }
        if (j == std::string::npos) break;
        i = j + 1;
    }
    std::string out;
    for (const auto& s : segs) {
        out += "/";
        out += s;
    }
    return out.empty() ? std::string("/") : out;
}


static jstring hooked_ufs_canonicalize0(JNIEnv* env, jclass, jstring jpath, jboolean /*ignore*/) {
    if (jpath == nullptr) return nullptr;

    // 先拿「未翻译的原始输入」—— 合成路径要原样返回它的规范化形式。
    const char* rawChars = env->GetStringUTFChars(jpath, nullptr);
    if (rawChars == nullptr) return nullptr;
    std::string raw(rawChars);
    env->ReleaseStringUTFChars(jpath, rawChars);

    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    if (real.empty()) return jpath;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    if (translated) {
        // 合成路径分支：**绝不返回沙箱路径，也不抛异常**。
        //
        // 两条都不能做：
        //   * 返回 realpath 结果 -> 那是 <sandbox>/... 直接暴露沙箱
        //   * 失败抛 IOException   -> StorageManager.fixupAppDir 等调用方会报错
        //     （实测日志：Failed to get canonical path for
        //       /storage/emulated/0/Android/data/com.nextvm.app/files/logs）
        //
        // 返回「逻辑规范化后的原始路径」：与 realpath 结果同形、实际不存在、不泄露。
        std::string canonical = canonicalize_logically(raw);
        LOGI("ufs-alias canonicalize0 [synth]: %s -> %s", raw.c_str(), canonical.c_str());
        return env->NewStringUTF(canonical.c_str());
    }

    // 非合成路径：保持 AOSP 语义（realpath 失败抛 IOException）
    char buf[PATH_MAX];
    const char* got = ::realpath(real.c_str(), buf);
    if (got == nullptr) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("canonicalize0", real.c_str(), err, 0);
        java_io_throw_ioexception(env, real.c_str(), err);
        return nullptr;
    }
    return env->NewStringUTF(buf);
}


static jobject hooked_java_linux_stat(JNIEnv* env, jclass, jstring jpath) {
    return java_io_stat_impl(env, jpath, 1);   // 跟随符号链接
}

static jobject hooked_java_linux_lstat(JNIEnv* env, jclass, jstring jpath) {
    return java_io_stat_impl(env, jpath, 0);   // 不跟随
}


static jobjectArray hooked_ufs_list0(JNIEnv* env, jclass, jobject file) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return nullptr;

    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return nullptr;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    DIR* d = (real_opendir != nullptr) ? real_opendir(real.c_str()) : ::opendir(real.c_str());
    if (d == nullptr) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("list0", real.c_str(), err, 0);
        // AOSP 的 list0 失败返回 null（File.list/listFiles 随后返回 null）
        return nullptr;
    }

    std::vector<std::string> names;
    for (;;) {
        errno = 0;
        struct dirent64* e = readdir64(d);   // AOSP 用 readdir64；用 readdir 会在 64 位上有 ABI 不匹配
        if (e == nullptr) {
            // readdir 返回 null 有两种情况：遍历结束（errno 不动/为 0），或出错。
            // 旧实现直接 break，把错误当成「目录为空」—— 这是「文件在但列表空」的
            // 一个可疑根因，所以这里必须把 errno 打出来。
            if (errno != 0) {
                int rd_err = errno;
                LOGE("ufs list0: readdir err=%d (%s) on %s", rd_err, strerror(rd_err), real.c_str());
                g_java_io_fs_fail.fetch_add(1);
                java_io_record("list0", real.c_str(), rd_err, 0);
            }
            break;
        }
        const char* n = e->d_name;
        if (n == nullptr) continue;
        if (strcmp(n, ".") == 0 || strcmp(n, "..") == 0) continue;
        names.emplace_back(n);
    }
    closedir(d);

    jclass strCls = env->FindClass("java/lang/String");
    if (strCls == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }
    jobjectArray arr = env->NewObjectArray(static_cast<jsize>(names.size()), strCls, nullptr);
    env->DeleteLocalRef(strCls);
    if (arr == nullptr) return nullptr;
    for (size_t k = 0; k < names.size(); ++k) {
        jstring s = env->NewStringUTF(names[k].c_str());
        if (s != nullptr) {
            env->SetObjectArrayElement(arr, static_cast<jsize>(k), s);
            env->DeleteLocalRef(s);
        }
    }
    if (translated) java_io_record("list0", real.c_str(), 0, 0);
    // 诊断：list0 是 File.listFiles 的唯一入口，必须能看到它拿到的路径和结果数。
    // 之前 java_io_record 只记「命中翻译」与「失败」，成功的 list0 完全不可见，
    // 导致「via 看不见离线页面」无法区分是「没列举」还是「列举为空」。
    LOGI("ufs list0%s: %s -> %zu entries%s", translated ? " [xlat]" : "",
         real.c_str(), names.size(), names.empty() ? " (EMPTY)" : "");
    return arr;
}

/* File.mkdir/mkdirs 的底层：只建最后一级，父目录不存在则失败返回 false */
static jboolean hooked_ufs_createDirectory0(JNIEnv* env, jclass, jobject file) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return JNI_FALSE;

    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return JNI_FALSE;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    int r;
    do {
        // AOSP: UnixFileSystem_md.c 用 mkdir(path, 0777)；umask 会再裁剪
        r = (real_mkdir != nullptr) ? real_mkdir(real.c_str(), 0777)
                                    : ::mkdir(real.c_str(), 0777);
    } while (r == -1 && errno == EINTR);

    if (r == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("createDirectory0", real.c_str(), err, 0);
        return JNI_FALSE;   // AOSP: 失败返回 false，不抛异常
    }
    if (translated) java_io_record("createDirectory0", real.c_str(), 0, 0);
    return JNI_TRUE;
}

/* File.createNewFile 的底层 */
static jboolean hooked_ufs_createFileExclusively0(JNIEnv* env, jclass, jstring jpath) {
    if (jpath == nullptr) return JNI_FALSE;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    if (real.empty()) return JNI_FALSE;

    // AOSP: if (strcmp(path, "/")) —— 根目录直接跳过，不尝试创建
    if (real == "/") return JNI_FALSE;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    int fd;
    do {
        fd = ::open(real.c_str(), O_RDWR | O_CREAT | O_EXCL, 0666);
    } while (fd == -1 && errno == EINTR);

    if (fd == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("createFileExclusively0", real.c_str(), err, 0);
        // AOSP: if (errno != EEXIST) JNU_ThrowIOExceptionWithLastError
        // 即 EEXIST 静默返回 false，其余失败要抛 IOException
        if (err != EEXIST) {
            java_io_throw_ioexception(env, real.c_str(), err);
        }
        return JNI_FALSE;
    }
    // AOSP: if (close(fd) == -1) JNU_ThrowIOExceptionWithLastError
    if (::close(fd) == -1) {
        int err = errno;
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("createFileExclusively0", real.c_str(), err, 0);
        java_io_throw_ioexception(env, real.c_str(), err);
        return JNI_FALSE;
    }
    if (translated) java_io_record("createFileExclusively0", real.c_str(), 0, 0);
    return JNI_TRUE;
}

/*
 * File.exists() / isFile() / isDirectory() / canRead() / canWrite() 全部走这个方法。
 * 不 hook 它 -> 存在性检查看的是未翻译的宿主路径 -> 沙箱里的文件被判为"不存在"。
 *
 * AOSP 的位掩码（java.io.FileSystem）：
 *   BA_EXISTS    = 0x01
 *   BA_REGULAR   = 0x02
 *   BA_DIRECTORY = 0x04
 *   （注意：AOSP 的这个方法不返回 BA_HIDDEN）
 * 失败返回 0（不抛异常）。
 */
static jint hooked_ufs_getBooleanAttributes0(JNIEnv* env, jclass, jstring jpath) {
    if (jpath == nullptr) return 0;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    if (real.empty()) return 0;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct stat st;
    int r;
    do {
        r = (real_stat != nullptr) ? real_stat(real.c_str(), &st) : ::stat(real.c_str(), &st);
    } while (r == -1 && errno == EINTR);

    if (r == -1) {
        int err = errno;
        // ENOENT / ENOTDIR 是"正常的不存在"，不算失败，也别刷环形缓冲
        if (err != ENOENT && err != ENOTDIR) {
            g_java_io_fs_fail.fetch_add(1);
            java_io_record("getBooleanAttributes0", real.c_str(), err, 0);
        }
        return 0;
    }

    int attrs = 0x01;                                   // BA_EXISTS
    if (S_ISREG(st.st_mode)) attrs |= 0x02;              // BA_REGULAR
    if (S_ISDIR(st.st_mode)) attrs |= 0x04;              // BA_DIRECTORY
    // AOSP 的 getBooleanAttributes0 只返回 EXISTS | REGULAR | DIRECTORY，
    // 不返回 BA_HIDDEN —— File.isHidden() 在 Java 层用 getName().startsWith(".") 判断。
    // 这里曾错误地加了 0x08，会让 File.isHidden() 看到错误结果。
    if (translated) java_io_record("getBooleanAttributes0", real.c_str(), 0, attrs);
    return static_cast<jint>(attrs);
}
/*
 * File.lastModified() —— AOSP: stat64 成功时返回 st_mtim.tv_sec*1000 + tv_nsec/1000000（毫秒）
 * 失败返回 0。
 */
static jlong hooked_ufs_getLastModifiedTime0(JNIEnv* env, jclass, jobject file) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return 0;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return 0;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct stat st;
    int r;
    do {
        r = (real_stat != nullptr) ? real_stat(real.c_str(), &st) : ::stat(real.c_str(), &st);
    } while (r == -1 && errno == EINTR);

    if (r == -1) {
        return 0;   // AOSP: 失败返回 0，不抛
    }
    jlong ms = static_cast<jlong>(st.st_mtim.tv_sec) * 1000
             + static_cast<jlong>(st.st_mtim.tv_nsec) / 1000000;
    if (translated) java_io_record("getLastModifiedTime0", real.c_str(), 0, 0);
    return ms;
}

/*
 * File.setLastModified(time) —— AOSP: 先 stat 取 atime，再用 utimes 设 mtime（毫秒转微秒）。
 * 失败返回 false。
 */
static jboolean hooked_ufs_setLastModifiedTime0(JNIEnv* env, jclass, jobject file, jlong time) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return JNI_FALSE;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return JNI_FALSE;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct stat st;
    if ((real_stat != nullptr ? real_stat(real.c_str(), &st) : ::stat(real.c_str(), &st)) != 0) {
        return JNI_FALSE;
    }
    struct timeval tv[2];
    tv[0].tv_sec = st.st_atim.tv_sec;          // 保留 atime
    tv[0].tv_usec = st.st_atim.tv_nsec / 1000;
    tv[1].tv_sec = static_cast<time_t>(time / 1000);
    tv[1].tv_usec = static_cast<suseconds_t>((time % 1000) * 1000);
    if (::utimes(real.c_str(), tv) != 0) {
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("setLastModifiedTime0", real.c_str(), errno, 0);
        return JNI_FALSE;
    }
    if (translated) java_io_record("setLastModifiedTime0", real.c_str(), 0, 0);
    return JNI_TRUE;
}

/*
 * File.setReadOnly() —— AOSP: stat 取 mode，chmod 去掉所有写位。
 */
static jboolean hooked_ufs_setReadOnly0(JNIEnv* env, jclass, jobject file) {
    jstring jpath = ufs_get_path(env, file);
    if (jpath == nullptr) return JNI_FALSE;
    std::string real;
    bool translated = false;
    java_io_resolve(env, jpath, &real, &translated);
    env->DeleteLocalRef(jpath);
    if (real.empty()) return JNI_FALSE;

    g_java_io_fs_total.fetch_add(1);
    if (translated) g_java_io_fs_translated.fetch_add(1);

    struct stat st;
    if ((real_stat != nullptr ? real_stat(real.c_str(), &st) : ::stat(real.c_str(), &st)) != 0) {
        return JNI_FALSE;
    }
    mode_t mode = st.st_mode & ~(S_IWUSR | S_IWGRP | S_IWOTH);
    if (::chmod(real.c_str(), mode) != 0) {
        g_java_io_fs_fail.fetch_add(1);
        java_io_record("setReadOnly0", real.c_str(), errno, 0);
        return JNI_FALSE;
    }
    if (translated) java_io_record("setReadOnly0", real.c_str(), 0, 0);
    return JNI_TRUE;
}





static bool install_java_io_hooks(JNIEnv* env, bool translate) {
    java_io_ensure_real();
    g_java_io_translate.store(translate);

    jclass cls = env->FindClass("libcore/io/Linux");
    if (cls == nullptr) {
        LOGE("installJavaIoHooks: cannot find libcore/io/Linux");
        if (env->ExceptionCheck()) env->ExceptionClear();
        return false;
    }

    JNINativeMethod methods[] = {
        {const_cast<char*>("open"),
         const_cast<char*>("(Ljava/lang/String;II)Ljava/io/FileDescriptor;"),
         reinterpret_cast<void*>(hooked_java_linux_open)},
        {const_cast<char*>("access"),
         const_cast<char*>("(Ljava/lang/String;I)Z"),
         reinterpret_cast<void*>(hooked_java_linux_access)},
        // Java 层文件系统写/列举（系统库不在 GOT patch 范围，只能在这里拦）
        {const_cast<char*>("mkdir"),
         const_cast<char*>("(Ljava/lang/String;I)V"),
         reinterpret_cast<void*>(hooked_java_linux_mkdir)},
        {const_cast<char*>("unlink"),
         const_cast<char*>("(Ljava/lang/String;)V"),
         reinterpret_cast<void*>(hooked_java_linux_unlink)},
        {const_cast<char*>("rename"),
         const_cast<char*>("(Ljava/lang/String;Ljava/lang/String;)V"),
         reinterpret_cast<void*>(hooked_java_linux_rename)},
        {const_cast<char*>("stat"),
         const_cast<char*>("(Ljava/lang/String;)Landroid/system/StructStat;"),
         reinterpret_cast<void*>(hooked_java_linux_stat)},
        {const_cast<char*>("lstat"),
         const_cast<char*>("(Ljava/lang/String;)Landroid/system/StructStat;"),
         reinterpret_cast<void*>(hooked_java_linux_lstat)},
        {const_cast<char*>("fstat"),
         const_cast<char*>("(Ljava/io/FileDescriptor;)Landroid/system/StructStat;"),
         reinterpret_cast<void*>(hooked_java_linux_fstat)},
    };

    // 逐个注册：批量 RegisterNatives 是全或无，失败时无法定位是哪个方法/什么异常。
    // 任何一个失败都打出来（含 ExceptionDescribe），并继续注册其余方法。
    const int kMethodCount = static_cast<int>(sizeof(methods) / sizeof(methods[0]));
    int registered = 0;
    for (int i = 0; i < kMethodCount; ++i) {
        jint one = env->RegisterNatives(cls, &methods[i], 1);
        if (one == JNI_OK) {
            registered++;
            LOGI("installJavaIoHooks: registered %s %s",
                 methods[i].name, methods[i].signature);
        } else {
            LOGE("installJavaIoHooks: FAILED %s %s code=%d",
                 methods[i].name, methods[i].signature, one);
            if (env->ExceptionCheck()) {
                env->ExceptionDescribe();
                env->ExceptionClear();
            }
        }
    }
    LOGI("installJavaIoHooks: %d/%d registered (translate=%d)",
         registered, kMethodCount, translate ? 1 : 0);
    const bool allOk = (registered == kMethodCount);
    env->DeleteLocalRef(cls);
    // ===== java.io.UnixFileSystem：File.listFiles / mkdirs / createNewFile 的真正底层 =====
    // 实测 dexdump：这三个都是 native 方法，且 File 不走 libcore.io.Linux。
    {
        jclass ufs = find_class_via_forname(env, "java/io/UnixFileSystem");
        if (ufs == nullptr) {
            LOGE("installJavaIoHooks: UnixFileSystem class not found");
        } else {
            JNINativeMethod ufsMethods[] = {
                {const_cast<char*>("list0"),
                 const_cast<char*>("(Ljava/io/File;)[Ljava/lang/String;"),
                 reinterpret_cast<void*>(hooked_ufs_list0)},
                {const_cast<char*>("createDirectory0"),
                 const_cast<char*>("(Ljava/io/File;)Z"),
                 reinterpret_cast<void*>(hooked_ufs_createDirectory0)},
                {const_cast<char*>("createFileExclusively0"),
                 const_cast<char*>("(Ljava/lang/String;)Z"),
                 reinterpret_cast<void*>(hooked_ufs_createFileExclusively0)},
                {const_cast<char*>("getBooleanAttributes0"),
                 const_cast<char*>("(Ljava/lang/String;)I"),
                 reinterpret_cast<void*>(hooked_ufs_getBooleanAttributes0)},
                {const_cast<char*>("getLastModifiedTime0"),
                 const_cast<char*>("(Ljava/io/File;)J"),
                 reinterpret_cast<void*>(hooked_ufs_getLastModifiedTime0)},
                {const_cast<char*>("setLastModifiedTime0"),
                 const_cast<char*>("(Ljava/io/File;J)Z"),
                 reinterpret_cast<void*>(hooked_ufs_setLastModifiedTime0)},
                {const_cast<char*>("setReadOnly0"),
                 const_cast<char*>("(Ljava/io/File;)Z"),
                 reinterpret_cast<void*>(hooked_ufs_setReadOnly0)},
                {const_cast<char*>("canonicalize0"),
                 const_cast<char*>("(Ljava/lang/String;Z)Ljava/lang/String;"),
                 reinterpret_cast<void*>(hooked_ufs_canonicalize0)},
            };
            const int n = static_cast<int>(sizeof(ufsMethods) / sizeof(ufsMethods[0]));
            for (int i = 0; i < n; ++i) {
                jint one = env->RegisterNatives(ufs, &ufsMethods[i], 1);
                if (one == JNI_OK) {
                    LOGI("installJavaIoHooks: ufs registered %s %s",
                         ufsMethods[i].name, ufsMethods[i].signature);
                } else {
                    LOGE("installJavaIoHooks: ufs FAILED %s %s code=%d",
                         ufsMethods[i].name, ufsMethods[i].signature, one);
                    if (env->ExceptionCheck()) {
                        env->ExceptionDescribe();
                        env->ExceptionClear();
                    }
                }
            }
            env->DeleteLocalRef(ufs);
        }
    }

    if (!allOk) {
        LOGE("installJavaIoHooks: only %d/%d registered", registered, kMethodCount);
        return false;
    }
    LOGI("installJavaIoHooks: SUCCESS (translate=%d)", translate ? 1 : 0);
    return true;
}

/**
 * JNI bridge for NativeHookBridge.nativeInstallJavaIoHooks(translate)
 */
JNIEXPORT jboolean JNICALL
Java_com_nextvm_core_hook_JavaIoHooks_nativeInstall(
    JNIEnv* env, jobject thiz, jboolean translate)
{
    (void)thiz;
    return install_java_io_hooks(env, translate == JNI_TRUE) ? JNI_TRUE : JNI_FALSE;
}

/**
 * v146：把 Java 层 open 的统计暴露给 Kotlin，由 DebugTrace 落盘。
 *
 * 为什么需要：guest 进程的 native 日志（LOGI）在该设备上会被吞，
 * 而「hook 到底有没有在翻译路径」只能从 native 侧看到。
 *
 * 返回格式："total=<n> fail=<n> translated=<n> translate=<0|1>"
 */
JNIEXPORT jstring JNICALL
Java_com_nextvm_core_hook_JavaIoHooks_nativeGetStats(
    JNIEnv* env, jobject thiz)
{
    (void)thiz;
    char buf[192];
    snprintf(buf, sizeof(buf),
             "total=%d fail=%d translated=%d translate=%d diag=%d",
             g_java_io_open_total.load(),
             g_java_io_open_fail.load(),
             g_java_io_translated.load(),
             g_java_io_translate.load() ? 1 : 0,
             g_java_io_diag_open.load());
    return env->NewStringUTF(buf);
}

/**
 * v146：重置统计（在 guest 启动时调用，便于按次观察）
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_JavaIoHooks_nativeResetStats(
    JNIEnv* env, jobject thiz)
{
    (void)env;
    (void)thiz;
    g_java_io_open_total.store(0);
    g_java_io_diag_open.store(0);
    g_java_io_open_fail.store(0);
    g_java_io_translated.store(0);
}

/**
 * v148：取出最近 N 条「失败 / 发生翻译」的 open|access 记录。
 *
 * 为什么需要：guest 的 native 日志被设备吞掉，而"哪个路径打不开、errno 是多少"
 * 是排查 Java 层 I/O 问题的第一手线索。Kotlin 侧把它写进 debug-trace.log。
 *
 * 返回多行文本："#seq op err=<errno|0> flags=0x.. path"
 */
JNIEXPORT jstring JNICALL
Java_com_nextvm_core_hook_JavaIoHooks_nativeGetRecent(
    JNIEnv* env, jobject thiz)
{
    (void)thiz;
    std::lock_guard<std::mutex> guard(g_java_io_recent_mu);
    int seq = g_java_io_recent_ring.seq();
    int count = seq < JAVA_IO_RECENT_CAP ? seq : JAVA_IO_RECENT_CAP;
    std::string out;
    for (int i = seq - count; i < seq; ++i) {
        const JavaIoRecord& r = g_java_io_recent_ring.at(i);
        char line[288];
        snprintf(line, sizeof(line), "#%d %s err=%d flags=0x%x %s\n",
                 i, r.op, r.err, static_cast<unsigned>(r.flags), r.path);
        out += line;
    }
    if (out.empty()) out = "(empty)";
    return env->NewStringUTF(out.c_str());
}

/**
 * v148：清空最近的 open/access 记录（便于按次观察）
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_JavaIoHooks_nativeClearRecent(
    JNIEnv* env, jobject thiz)
{
    (void)env;
    (void)thiz;
    std::lock_guard<std::mutex> guard(g_java_io_recent_mu);
    g_java_io_recent_ring.reset();
    // 与原实现等价：清零 seq 的同时也清零数据（原为 memset 整个数组）
    for (int i = 0; i < JAVA_IO_RECENT_CAP; ++i) {
        g_java_io_recent_ring.at(i) = JavaIoRecord{};
    }
}

} // extern "C"
