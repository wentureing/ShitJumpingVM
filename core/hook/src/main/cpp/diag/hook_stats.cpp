// 模块 diag/hook_stats：nativeGetHookStats 的输出组装（逐字搬自 native-hook.cpp 的 JNI 函数体）。
#include "diag_api.h"
#include "../state/native_state.h"
#include "../log.h"

#include <cstdio>

void diag_format_hook_stats(char* buf, size_t cap) {
    snprintf(buf, cap,
             "libs=%d patched=%d applied=%d slots=%d "
             "skipped_self=%d skipped_system=%d "
             "skipped_self_host=%d skipped_graphics=%d skipped_syslib=%d "
             "late_passes=%d late_libs=%d spoof=%d maps_lines=%d maps_hidden=%d "
             "patch_merged=%d sync_patch=%d sync_slow=%d "
             "sync_locked=%d sync_nf=%d sync_nf_dex=%d "
             "rules=%zu diag_no_xlat=%llu patch_req=%llu patch_pass=%llu observe_hits=%llu",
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
             static_cast<unsigned long long>(g_patch_passes.load()),
             static_cast<unsigned long long>(g_observe_hits.load()));
}
