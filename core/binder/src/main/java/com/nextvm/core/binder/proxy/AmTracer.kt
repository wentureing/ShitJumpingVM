package com.nextvm.core.binder.proxy

import android.content.ComponentName
import android.content.Intent
import com.nextvm.core.common.DebugFlags
import timber.log.Timber
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * AMS 代理调用追踪（AmTrace）：guest 进程所有 IActivityManager 调用，每个方法前 N 次带参数/结果/异常，并统计每方法调用次数。
 * 镜像文档：docs/代码镜像/core/binder/proxy/AmTracer.md
 */
class AmTracer(
    private val sink: (String) -> Unit = { Timber.tag(TAG).i(it) },
    private val perMethodMax: Int = DebugFlags.traceLimit(20),
) {
    private val counts = ConcurrentHashMap<String, AtomicInteger>()

    fun enter(methodName: String, args: Array<out Any>?) {
        val n = counts.getOrPut(methodName) { AtomicInteger(0) }.incrementAndGet()
        if (n <= perMethodMax) sink(">> " + methodName + argsText(args))
    }

    fun exit(methodName: String, args: Array<out Any>?, result: Any?, error: Throwable?) {
        val n = counts[methodName]?.get() ?: 0
        if (n > perMethodMax) return
        val sb = StringBuilder("<< ").append(methodName).append(argsText(args)).append(" -> ")
        if (error != null) {
            sb.append('!').append(error.javaClass.simpleName).append(": ").append(error.message)
        } else {
            sb.append(resultText(result))
        }
        sink(sb.toString())
    }

    /** 每方法调用次数汇总（排查「哪些记录没留下」用）。 */
    fun summary(): String = counts.entries
        .sortedByDescending { it.value.get() }
        .joinToString(" ") { it.key + "=" + it.value.get() }

    companion object {
        const val TAG = "AmTrace"

        internal fun argsText(args: Array<out Any>?): String {
            if (args == null || args.isEmpty()) return ""
            val sb = StringBuilder()
            for (a in args) {
                when (a) {
                    is String -> sb.append(" str=").append(a)
                    is ComponentName -> sb.append(" cmp=").append(a.flattenToShortString())
                    is Intent -> sb.append(" intent{cmp=").append(a.component?.flattenToShortString())
                        .append(" act=").append(a.action).append(" pkg=").append(a.`package`).append('}')
                    is Number -> sb.append(" num=").append(a)
                    is Boolean -> sb.append(" bool=").append(a)
                    else -> { /* binder / callback objects: skip */ }
                }
            }
            return sb.toString()
        }

        internal fun resultText(result: Any?): String = when (result) {
            null -> "null"
            is Int -> "int=$result"
            is Long -> "long=$result"
            is Boolean -> "bool=$result"
            is String -> "str(len=${result.length})"
            is ComponentName -> "cmp=" + result.flattenToShortString()
            else -> result.javaClass.simpleName
        }
    }
}
