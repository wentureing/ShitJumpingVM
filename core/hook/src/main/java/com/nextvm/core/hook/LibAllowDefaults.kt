package com.nextvm.core.hook

/**
 * G3 库级白名单的默认值（容器在 bind 前经 [NativeHookBridge.setupLibAllow] 下发）。
 *
 * **默认全空 = 不启用 = 零行为变化**（2026-12-04 回退）。
 *
 * 历史：
 *  - 2026-11-28 曾观测到开启后 via 崩 `fontDirectory == null` → 一度全空；
 *  - 2026-12-03 实测 via 不再崩，遂改为默认启用 `libjavacore`；
 *  - **2026-12-04 用户复测发现该版本引入两个缺陷**：① via **首页不加载** ② via
 *    **无法用返回键退出**（最后一页不退出、主页也退不出）。冷启动时 patch 窗口变长，
 *    探针 `N07/N09` 也会 skipped。⇒ **默认回退为不启用**，
 *    实验改动保留在分支 `feature/g3-libjavacore`。
 *
 * 若要重新启用：先解决上面两个行为偏移，并把 `SYM_ALLOW` 收窄到只读探测
 * （`stat`/`access` 优先，写操作 `mkdir`/`unlink`/`rename` 风险最高）。
 */
object LibAllowDefaults {

    /**
     * 只对这些 guest 生效（包级保险丝；**空 = 不对包限制**，对所有 guest 生效）。
     *
     * 2026-12-14：只对探针开（观测 WebView 的 syscall），其余 guest 不受影响。
     */
    val PKG_ALLOW: Set<String> = setOf("com.sandbox.probe")

    /**
     * 允许 patch 的库（子串匹配：`libjavacore` 命中 `/apex/.../libjavacore.so`）。
     *
     * 2026-12-14：观测 WebView 的 syscall（只观测不修改 —— 见 native-hook.cpp 的 ns_observe_only 分支）。
     * **Android 15 的 WebView 主库是 `libmonochrome_64.so`**（实测 libcTrace：Google WebView 是
     * monochrome 单库）；`libwebviewchromium` 保留兼容旧版。
     */
    val LIB_ALLOW: List<String> = listOf("libmonochrome", "libwebviewchromium")

    /**
     * 白名单库只 patch 这些符号（精确匹配，避免 open 命中 openat）。
     *
     * 仅在 `LIB_ALLOW` 非空时生效。曾用于 G3 实验（8 个：`open/openat/stat/access/readlink/mkdir/unlink/rename`）；
     * 恢复实验时按"只读优先"重新评估，见分支 `feature/g3-libjavacore`。
     *
     * 2026-12-14：加 `lstat` —— realpath(MakeAbsoluteFilePath) 走 lstat，之前不在名单里导致观测不到。
     */
    val SYM_ALLOW: List<String> = listOf(
        "open", "openat", "stat", "lstat", "access", "readlink",
        "mkdir", "unlink", "rename",
    )

    /**
     * 加载监视：对这些系统库各只放行 1 个"加载入口"符号。
     *
     * 命中后 `hooked_android_dlopen_ext` 才能接住 `System.loadLibrary` / `dlopen` 的加载完成事件，
     * 从而对新加载的库立即 patch。**每个库只放行这 1 个符号**，该库其它符号仍按 classify_lib skip。
     * 清空该列表即完全回退（native 侧 `g_load_monitor=false`）。
     * 说明见 `docs/设计/设计-嵌合方案v2-联网核实后完善.md` §8
     */
    val LOAD_MONITOR: List<Pair<String, String>> = listOf(
        "libart.so" to "android_dlopen_ext",
        "libdl.so" to "__loader_android_dlopen_ext",
    )
}
