package com.nextvm.core.hook

/**
 * G3 库级白名单的默认值（容器在 bind 前经 [NativeHookBridge.setupLibAllow] 下发）。
 *
 * **2026-12-03 起默认启用 `libjavacore`**：该项让 Java 层 `File`/`FileOutputStream` 等
 * （走 `libcore.io.Linux.open`，实现在 `libjavacore.so`）的路径也被 GOT patch 翻译到沙箱，
 * 否则默认配置下"Java 层落宿主、native 层落沙箱"（探针 J26/J27/N11 会 ENOENT）。
 *
 * 历史：2026-11-28 曾观测到开启后 via 在 `onPostResume` 崩
 * `IllegalArgumentException: fontDirectory == null`，故一度保持全空。2026-12-03 实测
 * **via 不再崩溃**（当前版本 + `libAllow=libjavacore` 连续多轮 all 正常），经用户确认后改为默认启用。
 * 旧结论归档见 `docs/archive/错误结论-2026-12/调查-G3导致via崩溃.md`。
 *
 * 扩展白名单库（如 `libandroidfw`）前必须真机验证：`hooked_open` 对"无规则命中"的路径
 * 必须与原 `open` 完全等价。
 */
object LibAllowDefaults {

    /** 只对这些 guest 生效（包级保险丝；**空 = 不对包限制**，对所有 guest 生效）。 */
    val PKG_ALLOW: Set<String> = emptySet()

    /** 允许 patch 的库（子串匹配：`libjavacore` 命中 `/apex/.../libjavacore.so`）。 */
    val LIB_ALLOW: List<String> = listOf("libjavacore")

    /**
     * 白名单库只 patch 这些符号（精确匹配，避免 open 命中 openat）。
     *
     * 这 8 个是**实测可用的最小集**（2026-12-03：`J26`/`J27`/`N11` 全绿）；
     * 扩项前需真机验证对应探针项。
     */
    val SYM_ALLOW: List<String> = listOf(
        "open", "openat", "stat", "access", "readlink",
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
