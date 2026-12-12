package com.nextvm.core.virtualization.diagnostics

import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import com.nextvm.core.virtualization.diagnostics.breadcrumb.GuestBreadcrumb

/**
 * v130：主线程卡顿采样 —— 主线程心跳超过 3s 未更新就把主线程栈写进 breadcrumb（每次卡顿一条，恢复时一条 RECOVERED）。
 * 只读观测、每进程一次、输出上限 20 次；说明：docs/代码镜像/core/virtualization/diagnostics/MainThreadStallWatchdog.md
 */
object MainThreadStallWatchdog {

    private const val MAX_STALLS_PER_PROCESS = 20
    private const val STALL_THRESHOLD_MS = 3000L
    private const val SAMPLE_INTERVAL_MS = 1000L
    private const val MAX_FRAMES = 25

    private var started = false

    @Volatile private var lastBeatMs = 0L
    @Volatile private var stallReported = false
    private var stallCount = 0
    private var stallStartMs = 0L

    /** 启动采样（幂等：每进程只启一次）；任何异常都吞掉，绝不影响 bind。 */
    fun start() {
        if (started) return
        started = true
        try {
            val mainLooper = Looper.getMainLooper() ?: return
            val mainHandler = Handler(mainLooper)
            lastBeatMs = SystemClock.uptimeMillis()
            val beat = object : Runnable {
                override fun run() {
                    lastBeatMs = SystemClock.uptimeMillis()
                    try {
                        mainHandler.postDelayed(this, SAMPLE_INTERVAL_MS)
                    } catch (_: Throwable) {
                    }
                }
            }
            mainHandler.post(beat)
            val t = Thread({
                while (true) {
                    try {
                        Thread.sleep(SAMPLE_INTERVAL_MS)
                    } catch (_: Throwable) {
                    }
                    try {
                        val now = SystemClock.uptimeMillis()
                        val stuckFor = now - lastBeatMs
                        if (stuckFor > STALL_THRESHOLD_MS) {
                            if (!stallReported) {
                                stallReported = true
                                stallStartMs = now - stuckFor
                                if (stallCount < MAX_STALLS_PER_PROCESS) {
                                    stallCount++
                                    GuestBreadcrumb.log(
                                        "v130-watchdog STUCK " + stuckFor + "ms main=" + topFrames(mainLooper)
                                    )
                                }
                            }
                        } else {
                            if (stallReported) {
                                stallReported = false
                                GuestBreadcrumb.log(
                                    "v130-watchdog RECOVERED after " + (now - stallStartMs) + "ms"
                                )
                            }
                        }
                    } catch (_: Throwable) {
                        // watchdog never dies on its own errors
                    }
                }
            }, "v130-watchdog")
            t.isDaemon = true
            t.start()
            GuestBreadcrumb.log("v130-watchdog started")
        } catch (_: Throwable) {
            // probe only; never break bind
        }
    }

    /** 主线程前 25 帧拼成一行；取不到栈时返回 `<no stack>`。 */
    private fun topFrames(mainLooper: Looper): String = try {
        mainLooper.thread?.stackTrace
            ?.take(MAX_FRAMES)
            ?.joinToString(" | ") { it.className + "." + it.methodName }
            ?: "<no stack>"
    } catch (_: Throwable) {
        "<no stack>"
    }
}
