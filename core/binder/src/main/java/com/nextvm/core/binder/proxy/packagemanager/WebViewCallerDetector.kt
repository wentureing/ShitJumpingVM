package com.nextvm.core.binder.proxy.packagemanager

/**
 * 判断当前调用是否来自 WebView（Chromium）：只看**近栈顶 MAX_DEPTH 帧**是否有 Chromium 帧。
 * 不用线程名（Chromium 线程上跑的 app 回调会被误判）。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/WebViewCallerDetector.md
 */
internal object WebViewCallerDetector {

    private const val MAX_DEPTH = 8

    private val PREFIXES = arrayOf(
        "org.chromium.",
        "com.android.webview.",
        "com.android.org.chromium.",
        "com.google.android.webview."
    )

    fun isWebViewStack(frames: Array<StackTraceElement>): Boolean {
        val limit = minOf(frames.size, MAX_DEPTH)
        for (i in 0 until limit) {
            val cls = frames[i].className
            if (PREFIXES.any { cls.startsWith(it) }) return true
        }
        return false
    }
}
