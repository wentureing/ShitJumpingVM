// 跨 TU 共享的类型与状态（N-1：为拆分 native-hook.cpp 做准备）。
// 定义仍在 native-hook.cpp（单 TU 时行为不变）；拆 TU 后各 TU 只 include 本头。
// 说明见 docs/架构/架构-native模块关系与技术路线.md
#ifndef NEXTVM_NATIVE_HOOK_STATE_H
#define NEXTVM_NATIVE_HOOK_STATE_H

#include <atomic>
#include <cstdint>
#include <mutex>

#include "core/diag_ring.h"

// ==================== 关键过程统计（插桩） ====================
// 只做原子计数：热路径不写日志，取值走 JNI（nativeGetHookStats）→ DebugTrace。
struct NativeHookStats {
    std::atomic<int> libs_scanned{0};
    std::atomic<int> libs_patched{0};
    std::atomic<int> libs_skipped_self{0};
    std::atomic<int> libs_skipped_system{0};
    // patch_library_got 层的过滤命中
    std::atomic<int> libs_skipped_self_host{0};
    std::atomic<int> libs_skipped_graphics{0};
    std::atomic<int> libs_skipped_syslib{0};
    std::atomic<int> libs_applied{0};
    std::atomic<int> slots_patched{0};
    std::atomic<int> late_passes{0};
    std::atomic<int> late_libs_added{0};
    // 去抖统计：到达时"已有未处理请求"的次数（只说明被合并，不代表丢请求）
    std::atomic<int> patch_merged{0};
    // F1+F2：dlopen 返回点同步 patch 单库的次数 / 其中超过 5ms 的次数
    std::atomic<int> sync_patch_calls{0};
    std::atomic<int> sync_patch_slow{0};
    // F1+F2 失败归因：拿不到锁（该投异步）/ 未定位到库（不该投异步）
    std::atomic<int> sync_miss_locked{0};
    std::atomic<int> sync_miss_notfound{0};
    // 观察器（无功能副作用）：未定位到的加载里，非 ELF 后缀（.dex/.oat/.vdex/.apk）的占比
    std::atomic<int> sync_miss_dex{0};
    std::atomic<int> spoof_calls{0};
    std::atomic<int> maps_lines{0};
    std::atomic<int> maps_hidden{0};
};
extern NativeHookStats g_native_stats;

// ==================== 文件系统 hook 观测设施 ====================
// total/translated/fail 三类计数；环形缓冲只在「命中翻译」或「失败」时记录。
struct FsOpStats {
    std::atomic<int> total{0};
    std::atomic<int> translated{0};
    std::atomic<int> fail{0};

    // std::atomic 不可拷贝/不可赋值 -> 显式删除，避免误用 = 构造新对象来"重置"
    FsOpStats() = default;
    FsOpStats(const FsOpStats&) = delete;
    FsOpStats& operator=(const FsOpStats&) = delete;

    void reset() {
        total.store(0);
        translated.store(0);
        fail.store(0);
    }
};
extern FsOpStats g_fs_mkdir_stats;
extern FsOpStats g_fs_opendir_stats;
extern FsOpStats g_fs_unlink_stats;
extern FsOpStats g_fs_rename_stats;
extern std::atomic<int> g_fs_logs;

constexpr int FS_RECENT_CAP = 32;
struct FsRecord {
    char op[12];
    char from[192];
    char to[192];
    int err;
};
// 取模覆盖环（机制在 core/diag_ring.h）；锁由调用方持有，模板不加锁
extern nextvm::diag::OverwriteRing<FsRecord, FS_RECENT_CAP> g_fs_recent_ring;
extern std::mutex g_fs_recent_mu;

// ==================== v148：failed-connect / failed-DNS 环形缓冲 ====================
struct V148Event {
    int64_t wall_ms;
    int32_t kind;  // 0 = connect failed, 1 = getaddrinfo failed
    int32_t err;   // errno (connect) or EAI code (getaddrinfo)
    uint16_t port; // connect only
    char ip[64];
    char host[128]; // getaddrinfo node only
};
constexpr int kV148Cap = 512;
extern nextvm::diag::DropNewRing<V148Event, kV148Cap> g_v148_ring;

// ==================== Java 层 open/access 环形缓冲 ====================
struct JavaIoRecord {
    char path[192];
    char op[8];
    int err;    // 0 = 成功
    int flags;
};
constexpr int JAVA_IO_RECENT_CAP = 32;
extern nextvm::diag::OverwriteRing<JavaIoRecord, JAVA_IO_RECENT_CAP> g_java_io_recent_ring;
extern std::mutex g_java_io_recent_mu;

#endif  // NEXTVM_NATIVE_HOOK_STATE_H
