package com.nextvm.core.virtualization.guestapp.startup

import com.nextvm.core.virtualization.diagnostics.dump.DexMemDump
import com.nextvm.core.virtualization.diagnostics.probe.StateProbe
import com.nextvm.core.virtualization.webview.WebViewWarmup
import com.nextvm.core.virtualization.webview.WebViewWatch
import java.io.File

/**
 * bind 完成后的 4 个后台观察任务（框架路径与 legacy 路径共用同一顺序）。
 *
 * 镜像文档：`docs/代码镜像/core/virtualization/lifecycle/startup/GuestBindBackgroundTasks.md`
 */
object GuestBindBackgroundTasks {

    fun scheduleObservers(packageName: String, filesDir: File) {
        DexMemDump.schedule(packageName, filesDir)
        StateProbe.schedule(packageName, filesDir)
        WebViewWatch.schedule(packageName, filesDir)
        WebViewWarmup.schedule(packageName, filesDir)
    }
}
