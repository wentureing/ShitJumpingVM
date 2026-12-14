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
#include "core/path/path_rules.h"
// 路径伪装纯逻辑（N1a 搬出）；本文件只保留绑定全局状态的薄转发
#include "core/path/path_spoof.h"
#include "core/path/diag_path.h"
// 有界诊断记录缓冲（header-only，零堆分配）：v148 / FsRecord / JavaIo 三处共用机制
#include "core/diag/diag_ring.h"
// GOT patch 纯计算（指针归一化 / 动态段解析 / 重定位遍历），host 可测
#include "core/lib/got_patch.h"
// /proc spoof 纯逻辑（路径判定 / status-stat-maps 文本变换），host 可测
#include "core/proc/proc_spoof.h"
// 跨 TU 共享的类型与状态（N-1）；定义仍在本文件，声明在 state.h
#include "state/native_state.h"

// 诊断 marker 合并数组容量（三张表之和的量级；超出会被截断，不影响正确性）
// 命中"诊断前缀豁免"的 open 次数（供 hook stats 观测）
// 库级 patch 作用域判定（N2-A 搬出）；本文件只保留日志文本与计数
#include "core/lib/lib_filter.h"
// 库名匹配纯逻辑（basename / 尾匹配），host 可测
#include "core/lib/lib_name.h"
#include "core/lib/observe_filter.h"
#include "core/proc/maps_line.h"
#include "diag/diag_api.h"
#include "hooks/hooks_api.h"
#include "install/install_api.h"
#include "path/path_api.h"
#include "procspoof/procspoof_api.h"
#include "seccomp/seccomp_api.h"
#include "javaio/javaio_api.h"
#include "bridge/bridge_api.h"

namespace mapsline = nextvm::mapsline;
// 诊断白名单（由 core/common/src/main/resources/diag_channels.tsv 生成，勿手改）
#include "core/diag/diag_channels.inc"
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

#include "log.h"

// ==================== Global State ====================


// Path redirection: source prefix → target prefix
// 加载监视开关（由 Kotlin 的 LibAllowDefaults.LOAD_MONITOR 经 JNI 下发）。
// **初始 false**：首趟 nativeInit 早于 setupLibAllow，若初始为 true，
// libart/libdl 的槽会在"配置尚未下发"时就被打上，之后关开关也撤不回来（A/B 失效）。

// Property spoofing: property name → spoofed value

// Hidden paths: paths that should appear non-existent

// ==================== 关键过程统计（插桩） ====================
// 类型 NativeHookStats 与 g_native_stats 的声明在 state.h（N-1 搬出）

// /proc/self spoofing
// v86 (diagnostic only, launch112): set in nativeSpoofProcSelf when the
// sc-maps-real flag file exists and the guest is CM. When true,
// build_spoofed_maps() returns the REAL maps instead of the rewritten
// view. The flag file is removed after the round; default false.

// v87 (diagnostic only, Tier 1 mmap probe): g_v87_probe_all is set in
// nativeSpoofProcSelf when the sc-mmap-probe flag file exists (any
// guest; used for the Unicom noise run). g_v87_window_open is set by
// install_hooks_callback when a shell loader lib (libDexHelper.so or
// libdexjni.so) first appears in the link map, and stays open until
// process death. The mmap gate is: window open AND (CM guest OR probe
// flag) AND anonymous (fd == -1, MAP_ANONYMOUS) AND PROT_EXEC AND
// length in [512KB, 1MB].

// v89 (diagnostic only, launch115): own window flag. CM path mirrors v87
// (DexHelper/dexjni link-map entry); probe-all (noise) path opens on the
// first link-map callback so a non-CM guest can prove liveness. The NOTIF
// handler and hooked_mprotect both gate on this flag AND g_v89_syscall
// (flag file files/sc-mmap-syscall, read in sc_arm), so without the flag
// v89 code exists in the binary but never executes.

// v89 arm switch (global so both the hook scope and the seccomp scope
// see it): true iff files/sc-mmap-syscall existed at sc_arm time.

// v90 (diagnostic only, launch116): BSS probe arm switch, same shape
// as g_v89_syscall: true iff files/sc-bss-probe existed at sc_arm
// time. The callback gates on this flag at use time, so without the
// flag the v90 code exists in the binary but never executes.

// v91 (diagnostic only, launch117): NOTIF pread existence probe +
// supervisor maps snapshot, same shape as g_v89_syscall/g_v90_bss_probe:
// true iff files/sc-v91-probe existed at sc_arm time. The NOTIF
// handler gates on this flag at use time, so without the flag the
// v91 code exists in the binary but never executes. g_sc_maps_fd is
// /proc/self/maps opened in sc_arm BEFORE the filter is installed
// (the supervisor thread's own openat would trap once the filter is
// live); snapshots lseek+read it (read is not in the trap set).

// v106 diagnostic safety: the CM guest installs its own fault handlers and
// the old SEGV witness re-installed/chained over them. That made a real
// Bitmap/Parcel fault recurse through the witness and hide the original
// tombstone. The witness and signal-channel interception are now opt-in
// through files/sc-enable-fault-witness.

// v57: while true, /proc/self spoofing is suspended and hooked readers
// get the real content. Opened around the CM guest's bind: the SecNeo
// mini-linker stub (libDexHelper.so) parses the real /proc/self/maps
// in its constructor to resolve libc symbols (sscanf) and locate its
// own image; the spoofed maps silently abort its registration chain,
// leaving every H.* native unregistered.

// Host package data dir prefix

// Virtual data root

// ==================== Original Function Pointers ====================


// Defined in the GOT/PLT section below: re-runs the patch pass so that
// libraries loaded after nativeInit (e.g. a packer shell's .so brought in
// via System.loadLibrary) receive the same GOT hooks as startup libraries.
// F1+F2：在 dlopen 返回点同步 patch 刚加载的那一个库。
// 返回值区分"该投异步"（kLocked）与"不该投"（kNotFound）——后者多为 dex/已 patch 的加载。

// ==================== 异步 patch 请求（2026-11-29） ====================
//
// `dlopen` 的返回点被 GPU 初始化(EGL/GLES)、ART native 库加载、WebView 共享，
// 在那个线程上做"遍历 8000 库 + 多次 mprotect + 持锁"会打乱调用方时序
// （实测：探针 UiProbe 触发 enableHardwareAcceleration → nCreateProxy 卡死 → 崩溃）。
//
// 因此 hook 内只置 dirty + notify（µs 级），由专用线程统一执行 pass。
// 新库被 patch 的延迟 ≈ 线程唤醒时间（几十 µs），不是轮询间隔。

/** hook 内调用：只置位 + 唤醒，成本恒定。 */
// 去抖窗口：app 启动会连续 dlopen 数百个库，若一请求一趟 pass（每趟遍历 ~1.9 万库）
// 实测 44 趟只新增 3 个库（93% 空跑）。
// 固定 50ms 窗口只能合并"同一瞬间"的请求（实测 merged=4、仍有 20/22 空跑），
// 所以改成"安静窗口"：等到连续 kPatchQuietMs 没有新请求再开跑，总等待不超过 kPatchMaxWaitMs。


/** 图形栈库加载：其 patch 恒为 skip（classify_lib 判 kGraphicsStack），
 *  触发 pass 只会白遍历 8000 库，且在图形初始化的敏感窗口内 —— 直接不触发。 */

// ==================== Path Redirection Logic ====================

// 纯逻辑在 core/path_rules.{h,cpp}（可 host 单测）；这里只做薄包装 + 全局状态绑定。
// 语义必须与 Java 侧 NativeHookBridge.translatePath 一致（共用 golden 向量，见
// core/hook/src/test/resources/golden/path_vectors.tsv）。

/**
 * Check if a path is hidden.
 */

/**
 * Check if a path needs redirection and return the redirected path.
 * Returns empty string if no redirection needed.
 */
// 诊断路径前缀快照：整体换指针，读路径无锁。配置变更极低频，旧快照不释放可接受。


/**
 * Check if a path is a /proc/self path that needs spoofing.
 */

// ==================== Hook Implementations ====================

// ==================== /proc/self Spoof Content ====================
// 路径判定与文本变换在 core/proc_spoof（R2-2 搬出）；本文件只留 IO 与 fd 构造。
// 用别名保持既有调用点的写法不变（枚举的唯一实现在 core）。

// path_spoof 的门面：只保留仍有调用点的（maps_line_visible / synthetic_* / transform_maps_line
// 在 R2-2 之后已无调用点，随本批删除）。


/**
 * Build the spoofed /proc/self/status: the real content with only the
 * Name line replaced. In a guest process Name reads "m.nextvm.app:p0";
 * replace it with the guest's comm (package truncated to 15 chars,
 * consistent with the comm spoof). Uid and TracerPid are kept real so
 * the content stays consistent with getuid() and with the actual
 * (untraced) state — the Java layer's fabricated Uid is NOT reused.
 */


/**
 * Build the spoofed /proc/<pid>/stat (also serves task/<main-tid>/stat):
 * the real content with the parenthesised comm field replaced by the
 * guest's comm. Every other field (pid, timings, sizes) stays real.
 */

/**
 * Classify a path as a spoofable /proc file (cmdline/maps/comm) for this
 * process — matches both /proc/self/<file> and /proc/<own-pid>/<file>.
 * Returns PROC_SPOOF_NONE when no spoofing applies (including when the
 * Java side never armed spoofing via nativeSpoofProcSelf).
 */


/**
 * Create an anonymous in-memory fd pre-filled with the spoofed content
 * for the given /proc file, positioned at offset 0. Falls back to a
 * tmpfile when memfd is unavailable. Returns -1 on failure.
 */

/**
 * Hooked open() — redirects file paths to sandbox, hides paths.
 */
// ---- 临时取证（2026-11-28）：定位 WebView 的读取者 ----
// 仅在 NS_HOOK_OPEN_DIAG=1 的诊断构建里使用：记录"谁 open 了 wvprobe 文件"。
// 日志用 raw syscall 写，避免递归进 hook；路径过滤用 strstr，常规 I/O 只多两次比较。
// 运行时开关：debug.nextvm.openDiag=1（诊断后关闭；不设编译宏，避免改 CMake）

// G3 白名单（2026-11-28）：包级 + 库级，pkg 先于 lib。配置走系统属性，逗号分隔：
// G3 白名单由**管理器在 bind 前下发**（nativeSetLibAllow），不读系统属性。
// 保护锁只在下发时拿；读路径（patch_library_got）本身是低频（每次 dlopen）。

// 2026-12-14：observe-only 快路径 —— 只有 PKG_ALLOW 命中的 guest 才置位。
// 未置位时 ns_observe_only 只做一次 atomic load（避免非观测 guest 的热路径 dladdr）。

// 因"白名单尚未下发"而被跳过的库：下发后由 repatch_loaded_libs() 重评

// 调用方需持 g_allow_mutex


// 白名单是否已下发（未下发 ⇒ 完全走原四级判据，零行为变化）

// 白名单库只 patch 允许的符号（默认 open/openat），避免替换整张 PLT。

// ---- 深挖 libjavacore：记录它调用的 I/O 变体（2026-11-28）----
// 开关 debug.nextvm.libcTrace=1（默认关，零开销）；只在 caller 含 libjavacore
// 或路径含 font/system/apex 时落 files/libc-trace.log。


// 只有"可能被 patch"的库才值得触发一趟 pass。
// 系统库/容器自身在 patch_library_got 里恒 skip，为它们触发 pass 只是白跑一次全量遍历
// （实测 late_passes=21~44 而真正新增的库只有 2~3 个）。

// v150-步骤0：验证能否绕过全量遍历直接定位单库的加载基址。
// dlinfo 不在 NDK 公开头文件里（bionic 未导出声明），所以用 dlsym 运行时解析；
// 取不到就记 UNAVAILABLE，回退时再考虑 dl_iterate_phdr 尾匹配。
// 只观测、不改逻辑；只记录 app 库（/data/app、/virtual、libprobe），避免刷屏。




// libjavacore 的 PLT I/O 符号：我们 hook 到的 vs 没 hook 到的（一次写盘）

// 2026-12-14：只观测不修改 —— 白名单观测库（libwebviewchromium）的调用跳过所有 translate
// （is_path_hidden / proc spoof / redirect_path），只做 trace 并原样调用 real_*。
// 目的：libcTrace / wv_read_trace 能看到 WebView 的 open/stat/readlink，但不改变它的行为。


/**
 * Hooked openat() — redirects file paths to sandbox, hides paths.
 */

/**
 * Hooked access() — checks sandbox path instead, hides paths.
 */

/**
 * Hooked stat() — stats sandbox path instead, hides paths.
 */

/**
 * Hooked lstat() — lstats sandbox path instead, hides paths.
 */

/**
 * Hooked readlink() — returns sandbox path instead.
 */

/**
 * Hooked fopen() — redirects file paths to sandbox, hides paths.
 */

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





// Returns: slot index if `name` is newly recorded, -2 if this call
// closed the window (caller emits the summary once), else -1.



/**
 * Hooked __system_property_get() — returns spoofed device properties.
 */

/**
 * Hooked dlopen() — after a successful load, patch the GOTs of any
 * libraries that just arrived. Packer shells (e.g. SecNeo's
 * libDexHelper.so) are dlopen'd by the guest Application long after
 * nativeInit's one-shot patch pass; without this, none of the hooks —
 * including the /proc/self spoofing — apply to the shell's own calls.
 */

/**
 * Hooked android_dlopen_ext() — same late-patch behavior as dlopen.
 * This is the entry point the native loader itself uses for
 * namespaced library loads (System.loadLibrary).
 */

/**
 * __loader_android_dlopen_ext 的 hook：libdl 内部转调的实际入口（比公开版多 caller_addr）。
 * 只在加载监视放行它时才会被打上槽；语义与 hooked_android_dlopen_ext 相同：
 * 真加载 → patch 新库 → 原样返回。
 */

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




// v89 (diagnostic only): control witness for mprotect. Same window/guest
// gate shape as hooked_mmap, plus the g_v89_syscall flag gate, so it is
// silent unless the v89 probe is armed. Cap 4096, then one CAP line.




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
// One table per guarded entry point (the two guards were separate
// flags before v72 and stay independent: being inside one must not
// suppress the other's logging).

// Defined further below (exempt svc trampoline: a bare svc whose
// instruction address the seccomp filter lets through). Declared
// here because nv_tid_acquire must use it — see its comment.
extern "C" long nv_seccomp_svc(long nr, long a0, long a1, long a2,
                               long a3);




/* ===== 文件系统 hook 观测设施（类型与状态声明在 state.h，N-1 搬出） ===== */





/* mkdir/mkdirat: 只建最后一级（AOSP 语义），父目录缺失时返回 -1/ENOENT。 */


/* unlink/unlinkat: 安全红线 —— 不重定向会删到宿主真实文件。 */


/* rename: 源/目标各自翻译（保存网页的「临时 -> 正式」这一步）。 */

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

/**
 * v89 (diagnostic only): GOT mprotect control witness. Records every
 * mprotect in the v89 window (no prot filter here — the BPF pre-filter
 * lives only on the seccomp path). The SecNeo stub's PLT mprotect calls
 * are visible only because the stub exception below patches mprotect
 * alongside mmap; raw-svc mprotect from any module is invisible here
 * and is the seccomp witness's job. Forbidden zone mirrors hooked_mmap:
 * integer compares, one atomic counter, LOGI, real_mprotect only.
 */

// ==================== GOT/PLT Hook Installation ====================

/**
 * Check if a memory address is safely readable using mincore() as a fast check,
 * falling back to a SIGSEGV-safe read probe.
 */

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




/**
 * Hook entry: maps a symbol name to our hook function and the saved original pointer.
 */


/**
 * Replace a single GOT entry.
 * Makes the GOT page writable, swaps the pointer, restores permissions.
 *
 * @param got_addr  Pointer to the GOT entry to patch
 * @param new_func  The hook function to install
 * @param old_func  Output: the original function pointer that was in the GOT
 * @return true on success
 */

// ==================== R2-6b：RELA 遍历的回调（策略层）====================
// 纯遍历在 core/got_patch::for_each_reloc；这里只做"该不该 patch / 怎么写槽"。





/**
 * Process a single loaded shared object: find its GOT and patch entries.
 *
 * Parses the ELF dynamic section to locate .rel.plt / .rela.plt relocations,
 * then patches GOT entries for our target symbols.
 */

// Base addresses already processed by a patch pass. Libraries loaded
// after nativeInit are patched by re-running the pass from the dlopen
// hooks; this set keeps the pass idempotent and cheap.

// v90 (diagnostic only, launch116): INIT 后 BSS 读取，见
// nvdbg2/launch116/probe-design-v90-bss.md。FNV-1a 64 位指纹：
// 只记 keybuf 指纹，不记原始 key 字节。

// v90: 读一个壳库 INIT 后的 BSS 槽位并记一行 V90B BSS。
// 只读不写；读前先过 is_address_readable（patch_got_entry 同款），
// 不可读只记 SKIP，不解引用。每库上限 8 条 + 一行 CAP。
// 槽位（Tier 0 已核，两库布局一致）：
//   DexHelper: BSS 页 = base + 0x15000；dexjni: base + 0x13000。
//   +0x40 = pread#2 offset, +0x50 = keybuf#1（20 字节）,
//   +0x7c = pread#1 offset, +0x80 = key 派生值（只记布尔）。

/**
 * dl_iterate_phdr callback — called for each loaded shared object.
 * We find the PT_DYNAMIC segment and use it to locate GOT entries.
 */

/**
 * Install GOT/PLT hooks into all currently loaded shared objects.
 */

// Seccomp raw-syscall diagnostic: forward declaration (impl below).
// Refreshed after every late-patch pass so libraries loaded by the
// guest (e.g. a packer's .so) become attributable in the trap log.

/**
 * 白名单下发后，重评"因白名单尚未下发而跳过"的库（只对命中的库补 patch）。
 * 这是 g_skipped_libs 的唯一消费点；无命中则零开销。
 */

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
}  // namespace


// 观察器（无功能副作用）：非 ELF 后缀的加载（这些本来就不在 dl_iterate_phdr 里）


/**
 * Re-run the GOT patch pass so libraries loaded after nativeInit
 * (via dlopen / android_dlopen_ext / Runtime.nativeLoad) receive the
 * same hooks as startup libraries. Idempotent: libraries already
 * processed are skipped via g_patched_bases.
 */

/**
 * 异步 patch 线程（2026-11-29）。
 *
 * hook 内只 request_patch_pass()；实际遍历 8000 库 + mprotect 全部在这里做，
 * 从而把 `dlopen` 返回点还给调用方（GPU/ART/WebView 的初始化时序不再被打断）。
 * 等待上限 200ms 只是兜底（正常情况下 notify 立刻唤醒，延迟几十 µs）。
 */


// ==================== Java 层 open/access 环形缓冲 ====================
// 类型与声明在 state.h（N-1 搬出）；锁由调用方持有。
// 必须定义在 extern "C" 之外：C++ 类型（模板/互斥量）不能有 C language linkage。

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
    JNI_ENTRY_ONCE("nativeInit");
    (void)env; (void)thiz;
    std::lock_guard<std::mutex> lock(g_mutex);

    if (g_initialized) {
        LOGI("Native hook engine already initialized");
        return JNI_TRUE;
    }

    LOGI("Initializing NEXTVM native hook engine...");
    jni_selfcheck();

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
    JNI_ENTRY_ONCE("nativeGetFsStats");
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
    JNI_ENTRY_ONCE("nativeGetHookStats");
    (void)thiz;
    char buf[768];
    diag_format_hook_stats(buf, sizeof(buf));
    return env->NewStringUTF(buf);
}

/* N2-C 第 2 步：bind 之后由 Kotlin 侧主动触发一次延迟 patch（修复 L6 触发链断裂）。
 * 返回 true 表示已执行；实际新增库数见 hook stats 的 late_libs。 */
JNIEXPORT jboolean JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativePatchNewlyLoaded(
    JNIEnv* env, jobject thiz)
{
    JNI_ENTRY_ONCE("nativePatchNewlyLoaded");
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
    JNI_ENTRY_ONCE("nativeSetLibAllow");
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
    JNI_ENTRY_ONCE("nativeSetDiagRoots");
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
    JNI_ENTRY_ONCE("nativeSetLoadMonitor");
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
    JNI_ENTRY_ONCE("nativeGetFsRecent");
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
    JNI_ENTRY_ONCE("nativeResetFsStats");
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
    JNI_ENTRY_ONCE("nativeAddPathRedirection");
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
    JNI_ENTRY_ONCE("nativeRemovePathRedirection");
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
    JNI_ENTRY_ONCE("nativeClearPathRedirections");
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
    JNI_ENTRY_ONCE("nativeSpoofProcSelf");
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
    JNI_ENTRY_ONCE("nativeSetProcSpoofSuspended");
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
    JNI_ENTRY_ONCE("nativeReadRealMaps");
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
    JNI_ENTRY_ONCE("nativeSetProcessName");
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
 * Arm the seccomp raw-syscall diagnostic in this (guest stub)
 * process. MUST match Kotlin: nativeArmSeccompDiag(logPath: String)
 */
JNIEXPORT void JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeArmSeccompDiag(
    JNIEnv* env, jobject thiz, jstring logPath)
{
    JNI_ENTRY_ONCE("nativeArmSeccompDiag");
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
    JNI_ENTRY_ONCE("nativeDumpConnectProbe");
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
    JNI_ENTRY_ONCE("nativeSpoofSystemProperty");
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
    JNI_ENTRY_ONCE("nativeHidePath");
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
    JNI_ENTRY_ONCE("nativeUnhidePath");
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
    JNI_ENTRY_ONCE("nativeCleanup");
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
    JNI_ENTRY_ONCE("nativeSetHostDataPrefix");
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
    JNI_ENTRY_ONCE("nativeSetVirtualDataRoot");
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
    JNI_ENTRY_ONCE("nativeGetRedirectCount");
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
    JNI_ENTRY_ONCE("nativeGetPropertySpoofCount");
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
    JNI_ENTRY_ONCE("nativeIsInitialized");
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

// Type alias matching ART's native signature for Runtime.nativeLoad（NativeLoadFn 已随
// install/runtime_load.cpp 迁走：见该文件顶部）


/**
 * Install the Runtime.nativeLoad hook using RegisterNatives.
 *
 * Approach:
 * 1. Find java.lang.Runtime class
 * 2. Save original nativeLoad function pointer via GetMethodID + JNI internal lookup
 * 3. Register our hooked version via RegisterNatives
 */

/**
 * JNI bridge for NativeHookBridge.nativeInstallRuntimeLoadHook()
 */
JNIEXPORT jboolean JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeInstallRuntimeLoadHook(
    JNIEnv* env, jobject thiz)
{
    JNI_ENTRY_ONCE("nativeInstallRuntimeLoadHook");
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

// v146：Java 层 open 的统计。guest 的 native 日志会被设备吞掉，
// 所以把关键计数暴露给 Kotlin，由 DebugTrace 落盘到 debug-trace.log。
/** 容器自身诊断文件的 open 次数（不计入 total，也不占日志配额）。 */

/* Java 层文件系统（mkdir/unlink/rename/opendir）统计 */

// ==================== v148：与 AOSP 语义等价所需的缓存引用 ====================
// 旧实现每次 open 都 FindClass + GetMethodID，且失败时抛 FileNotFoundException
// （AOSP 抛 ErrnoException）—— 这会让 catch(ErrnoException) 的调用者走错分支，
// 实测导致 Via 完全不可交互。这里改为：引用缓存 + 异常类型对齐 + EINTR 重试。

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


/** v148：抛 libcore.io.ErrnoException（AOSP 行为）；拿不到则退回 FileNotFoundException。 */


/** 构造 FileDescriptor（用缓存的 jmethodID） */

/** 把 jstring 路径解析成真实路径；*translated 标记是否命中规则 */

/* 前置声明：open/access 定义在本文件较早位置，而 java_io_throw_npe 定义在后面 */

/* 前置声明：定义在文件更下方，open 的日志过滤会用到 */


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

/* Libcore.os.stat / lstat 的统一实现；followSymlink 区分两者。 */

/* 从 java.io.FileDescriptor 取原始 fd（字段是 private int descriptor）。 */

/*
 * Libcore.os.fstat(FileDescriptor) -> StructStat
 *
 * 为什么必须有：FileInputStream 构造时会 fstat 一次拿文件长度与类型
 * （IoUtils / IoBridge 的校验路径）。不 hook 它，fd 是沙箱里的 fd，
 * 但 fstat 本身不需要路径，所以不翻译也不会错 —— 真正的问题是
 * 有些调用方会先 stat 路径再 fstat 交叉验证。
 * 这里实现它是为了让「返回宿主形态路径」后整条链没有缺口。
 */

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








/* File.mkdir/mkdirs 的底层：只建最后一级，父目录不存在则失败返回 false */

/* File.createNewFile 的底层 */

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
/*
 * File.lastModified() —— AOSP: stat64 成功时返回 st_mtim.tv_sec*1000 + tv_nsec/1000000（毫秒）
 * 失败返回 0。
 */

/*
 * File.setLastModified(time) —— AOSP: 先 stat 取 atime，再用 utimes 设 mtime（毫秒转微秒）。
 * 失败返回 false。
 */

/*
 * File.setReadOnly() —— AOSP: stat 取 mode，chmod 去掉所有写位。
 */






/**
 * JNI bridge for NativeHookBridge.nativeInstallJavaIoHooks(translate)
 */
JNIEXPORT jboolean JNICALL
Java_com_nextvm_core_hook_JavaIoHooks_nativeInstall(
    JNIEnv* env, jobject thiz, jboolean translate)
{
    JNI_ENTRY_ONCE("nativeInstall");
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
    JNI_ENTRY_ONCE("nativeGetStats");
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
    JNI_ENTRY_ONCE("nativeResetStats");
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
    JNI_ENTRY_ONCE("nativeGetRecent");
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
    JNI_ENTRY_ONCE("nativeClearRecent");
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
