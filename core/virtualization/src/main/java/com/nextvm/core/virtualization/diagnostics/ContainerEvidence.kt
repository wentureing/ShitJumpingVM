package com.nextvm.core.virtualization.diagnostics

import android.os.Process
import android.os.SystemClock
import com.nextvm.core.common.DebugFlags
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * 容器侧证据快照：**bind 完成后一次写全**，作为该 guest 进程所有证据的唯一入口。
 *
 * 探针只报"guest 看到了什么"；这里报"容器做了什么"（patch 计数、开关、身份），
 * 两者由 `tools/probe/reconcile.mjs` 对账。说明见
 * docs/代码镜像/core/virtualization/diagnostics/ContainerEvidence.md
 */
object ContainerEvidence {

    private const val FILE_PREFIX = "container-evidence-"

    /** 一次写全；失败不抛（不能因为写证据失败影响 guest）。 */
    fun writeOnce(
        filesDir: File,
        packageName: String,
        instanceId: String,
        nativeHookStats: String,
    ) {
        try {
            val pid = Process.myPid()
            val o = JSONObject()
            o.put("schema", 1)
            o.put("pid", pid)
            o.put("uptimeMs", SystemClock.uptimeMillis())
            o.put("wallMs", System.currentTimeMillis())

            o.put("guest", JSONObject().apply {
                put("packageName", packageName)
                put("instanceId", instanceId)
                put("slot", currentSlot())
                put("processName", runCatching { android.app.Application.getProcessName() }
                    .getOrDefault("unknown"))
                put("filesDir", filesDir.absolutePath)
            })

            o.put("flags", JSONObject().apply {
                put("javaIo", DebugFlags.str(DebugFlags.JAVA_IO))
                put("javaIoTranslate", DebugFlags.str(DebugFlags.JAVA_IO_TRANSLATE))
                put("libAllow", DebugFlags.str("libAllow"))
                put("symAllow", DebugFlags.str("symAllow"))
                put("pkgAllow", DebugFlags.str("pkgAllow"))
                put("openDiag", DebugFlags.str("openDiag"))
                put("loadMonitor", DebugFlags.str("loadMonitor"))
                put("secNeoProbe", DebugFlags.str("secNeoProbe"))
                put("verbose", DebugFlags.str(DebugFlags.VERBOSE))
            })

            o.put("native", JSONObject().apply {
                put("raw", nativeHookStats)
                // 解析出关键数字，便于脚本直接读（解析失败的项缺省 -1）
                for (k in listOf("applied", "slots", "late_passes", "sync_patch", "sync_slow",
                        "sync_locked", "sync_nf", "sync_nf_dex", "patch_req", "patch_pass")) {
                    put(k, parseIntField(nativeHookStats, k))
                }
            })

            o.put("evidence", listEvidence(filesDir, pid))

            val f = File(filesDir, "$FILE_PREFIX$pid.json")
            f.writeText(o.toString())
        } catch (_: Throwable) {
            // 证据写入失败不影响 guest
        }
    }

    /**
     * 当前进程占的 slot。
     *
     * 用 `VirtualCallerResolver` 的**静态**缓存 —— 它在进程**改名之前**从 `com.nextvm.app:pN`
     * 抓到并缓存（改名后进程名变成纯 guest 包名，再也读不到 `:pN`）。
     * 拿不到时回落 -1（不再解析进程名，那条路在当前设计下必然失败）。
     */
    private fun currentSlot(): Int =
        runCatching { com.nextvm.core.binder.VirtualCallerResolver.cachedSlotOrMinusOne() }
            .getOrDefault(-1)

    /** `hook stats` 是 `key=value` 空格分隔；取不到返回 -1。 */
    private fun parseIntField(stats: String, key: String): Int {
        val marker = "$key="
        val i = stats.indexOf(marker)
        if (i < 0) return -1
        var j = i + marker.length
        val sb = StringBuilder()
        while (j < stats.length && (stats[j].isDigit() || stats[j] == '-')) {
            sb.append(stats[j]); j++
        }
        return sb.toString().toIntOrNull() ?: -1
    }

    /**
     * 本次进程的证据文件清单（文件名 + 大小 + mtime）。
     *
     * **只列清单，不复制内容**：`breadcrumb` / `debug-trace` 这类是 append-only 高频日志，
     * 复制进来会引入锁且体积失控；清单让外部脚本知道"该拿哪些"。
     */
    private fun listEvidence(dir: File, pid: Int): JSONArray {
        val arr = JSONArray()
        val files = dir.listFiles() ?: return arr
        for (f in files) {
            if (!f.isFile) continue
            // 与本进程相关的 + 全局的（checks.log / probe-*.json 等）
            val name = f.name
            val mine = name.contains("-$pid.")
            try {
                arr.put(JSONObject().apply {
                    put("name", name)
                    put("bytes", f.length())
                    put("mtimeMs", f.lastModified())
                    put("thisPid", mine)
                })
            } catch (_: Throwable) {
            }
        }
        return arr
    }
}
