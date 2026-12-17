package com.nextvm.core.binder.proxy.packagemanager

import com.nextvm.core.common.DebugFlags

/**
 * 判断当前调用是否来自 WebView（Chromium）。
 * 2026-12-17：ClassLoader 判据（默认开；`debug.nextvm.webviewCl=0` 可关）：
 * 取**最内层非框架帧**，若该类由 WebView 的 ClassLoader（WebView APK 的 PathClassLoader）加载 → 是 WebView。
 * WebView CL 不可得 / 开关关 / release（DebugFlags 关闭）→ 回退「全栈只认 org.chromium.base.BuildInfo」。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/WebViewCallerDetector.md
 */
internal object WebViewCallerDetector {

    private const val BUILD_INFO = "org.chromium.base.BuildInfo"

    private val FRAMEWORK_PREFIXES = arrayOf(
        "android.",
        "androidx.",
        "java.",
        "javax.",
        "dalvik.",
        "kotlin.",
        "com.nextvm."
    )

    /** 全栈 BuildInfo（S1 兜底，也可用开关回退）。 */
    fun isWebViewStack(frames: Array<StackTraceElement>): Boolean =
        frames.any { it.className.startsWith(BUILD_INFO) }

    /** ClassLoader 判据（默认开）；不可用/关闭时回退全栈 BuildInfo。 */
    fun isWebViewCaller(): Boolean {
        if (DebugFlags.isOn(DebugFlags.WEBVIEW_CL, true)) {
            val cl = webViewClassLoader()
            if (cl != null) {
                return isCalledFromWebViewClassLoader(Thread.currentThread().stackTrace, cl)
            }
        }
        return isWebViewStack(Thread.currentThread().stackTrace)
    }

    /** WebView 的 ClassLoader：优先 WebViewFactory.getWebViewClassLoader()，否则已加载的 BuildInfo 的 CL。 */
    private fun webViewClassLoader(): ClassLoader? {
        try {
            val factory = Class.forName("android.webkit.WebViewFactory")
            val m = factory.getDeclaredMethod("getWebViewClassLoader")
            m.isAccessible = true
            (m.invoke(null) as? ClassLoader)?.let { return it }
        } catch (_: Throwable) {
        }
        return try {
            Class.forName(BUILD_INFO).classLoader
        } catch (_: Throwable) {
            null
        }
    }

    /** 最内层非框架帧的类由 WebView CL 实际加载（其 ClassLoader === webViewCl）→ true。 */
    private fun isCalledFromWebViewClassLoader(
        frames: Array<StackTraceElement>,
        webViewCl: ClassLoader,
    ): Boolean {
        for (f in frames) {
            val name = f.className
            if (FRAMEWORK_PREFIXES.any { name.startsWith(it) }) continue
            return try {
                val cls = Class.forName(name, false, webViewCl)
                cls.classLoader === webViewCl
            } catch (_: Throwable) {
                false
            }
        }
        return false
    }
}
