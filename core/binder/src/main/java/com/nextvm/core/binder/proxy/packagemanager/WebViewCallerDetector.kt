package com.nextvm.core.binder.proxy.packagemanager

/**
 * 判断当前调用是否来自 WebView 的 BuildInfo（Chromium 查宿主包名的唯一入口）。
 * 2026-12-17 缓解（紧邻帧）：找到 `ApplicationPackageManager.getPackageInfo` 帧后，
 * 跳过框架帧，下一个非框架帧必须是以 `org.chromium.base.BuildInfo` 开头的类。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/WebViewCallerDetector.md
 */
internal object WebViewCallerDetector {

    private const val BUILD_INFO = "org.chromium.base.BuildInfo"
    private const val APP_PM = "android.app.ApplicationPackageManager"

    private val FRAMEWORK_PREFIXES = arrayOf(
        "android.",
        "java.",
        "javax.",
        "dalvik.",
        "com.nextvm."
    )

    fun isWebViewStack(frames: Array<StackTraceElement>): Boolean {
        val i = frames.indexOfFirst {
            it.className == APP_PM && it.methodName == "getPackageInfo"
        }
        if (i < 0) return false
        for (k in i + 1 until frames.size) {
            val cn = frames[k].className
            if (FRAMEWORK_PREFIXES.any { cn.startsWith(it) }) continue
            return cn.startsWith(BUILD_INFO)
        }
        return false
    }
}
