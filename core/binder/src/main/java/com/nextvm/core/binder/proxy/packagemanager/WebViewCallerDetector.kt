package com.nextvm.core.binder.proxy.packagemanager

/**
 * 判断当前调用是否来自 WebView（Chromium）；供容器包名查询「只对 WebView 放行」用。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/WebViewCallerDetector.md
 */
internal object WebViewCallerDetector {

    private val PREFIXES = arrayOf(
        "org.chromium.",
        "com.android.webview.",
        "com.android.org.chromium.",
        "com.google.android.webview."
    )

    fun isWebViewStack(frames: Array<StackTraceElement>): Boolean =
        frames.any { frame ->
            PREFIXES.any { prefix -> frame.className.startsWith(prefix) }
        }

    fun isWebViewThread(threadName: String): Boolean =
        threadName.contains("Chromium", ignoreCase = true) ||
            threadName.startsWith("Chrome_")
}
