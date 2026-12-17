package com.nextvm.core.binder.proxy.packagemanager

/**
 * 判断当前调用是否来自 WebView 的 BuildInfo（Chromium 查宿主包名 `com.nextvm.app` 的入口）。
 * 2026-12-17 回退：紧邻帧判据在 via 的真实调用栈上不匹配（`BuildInfo.<init>` 查
 * `getPackageInfo` 得 null → ExceptionInInitializerError → via/probe 崩）→ 回退到全栈只认 BuildInfo。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/WebViewCallerDetector.md
 */
internal object WebViewCallerDetector {

    private const val BUILD_INFO = "org.chromium.base.BuildInfo"

    fun isWebViewStack(frames: Array<StackTraceElement>): Boolean =
        frames.any { it.className.startsWith(BUILD_INFO) }
}
