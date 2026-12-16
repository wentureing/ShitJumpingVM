package com.nextvm.core.binder.proxy.packagemanager

/**
 * 判断当前调用是否来自 WebView 的 BuildInfo（Chromium 查宿主包名的唯一入口）。
 * 全栈查找：BuildInfo.getAll 距栈顶可达 10+ 帧；不用线程名（WebView 线程里的 app 回调会误判）。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/WebViewCallerDetector.md
 */
internal object WebViewCallerDetector {

    private const val BUILD_INFO = "org.chromium.base.BuildInfo"

    fun isWebViewStack(frames: Array<StackTraceElement>): Boolean =
        frames.any { it.className.startsWith(BUILD_INFO) }
}
