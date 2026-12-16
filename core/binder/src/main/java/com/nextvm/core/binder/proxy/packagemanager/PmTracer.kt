package com.nextvm.core.binder.proxy.packagemanager

import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import com.nextvm.core.common.DebugFlags
import timber.log.Timber
import java.util.concurrent.atomic.AtomicInteger

/**
 * PM 代理调用的只读追踪（PmTrace）：进入/离开各记一行，只观测不改行为。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/PmTracer.md
 */
class PmTracer(
    private val sink: (String) -> Unit = { Timber.tag(TAG).i(it) },
    private val maxRecords: Int = DebugFlags.traceLimit(DEFAULT_MAX),
) {
    private val count = AtomicInteger(0)

    fun enter(methodName: String, args: Array<out Any>?) {
        record(methodName, args, null, null, entering = true)
    }

    fun exit(methodName: String, args: Array<out Any>?, result: Any?, error: Throwable?) {
        record(methodName, args, result, error, entering = false)
    }

    private fun record(
        methodName: String,
        args: Array<out Any>?,
        result: Any?,
        error: Throwable?,
        entering: Boolean,
    ) {
        try {
            val n = count.incrementAndGet()
            if (n > maxRecords) return
            val sb = StringBuilder()
            // WV> marks queries about WebView/GMS packages — the prime
            // suspects for a silently-missing init dependency.
            val pkgArg = args?.firstOrNull { it is String } as? String
                ?: (args?.firstOrNull { it is ComponentName } as? ComponentName)?.packageName
            if (pkgArg != null && pkgArg in WV_PACKAGES || methodName.contains("WebView")) {
                sb.append("WV> ")
            }
            sb.append(if (entering) ">> " else "<< ").append(methodName)
            if (args != null) {
                for (a in args) {
                    when (a) {
                        is String -> sb.append(" str=").append(a)
                        is ComponentName -> sb.append(" cmp=")
                            .append(a.flattenToShortString())
                        is Intent -> sb.append(" intent{cmp=")
                            .append(a.component?.flattenToShortString())
                            .append(" act=").append(a.action)
                            .append(" pkg=").append(a.`package`).append('}')
                        else -> { /* binder/other objects: skip */ }
                    }
                }
                if (entering) {
                    val flags = extractFlags(args, 1)
                    if (flags != 0) sb.append(" flags=0x").append(flags.toString(16))
                }
            }
            if (!entering) {
                sb.append(" -> ")
                if (error != null) {
                    sb.append('!').append(error.javaClass.simpleName)
                        .append(": ").append(error.message)
                } else {
                    sb.append(summarizeResult(result))
                }
            }
            sink(sb.toString())
        } catch (_: Exception) {
            // Tracing must never break the proxied call.
        }
    }

    companion object {
        const val TAG = "PmTrace"
        const val DEFAULT_MAX = 400

        private val WV_PACKAGES = setOf(
            "com.google.android.webview",
            "com.android.webview",
            "com.google.android.gms"
        )

        private fun extractFlags(args: Array<out Any>, startIndex: Int = 0): Int {
            return args.drop(startIndex)
                .firstOrNull { it is Number }
                ?.let { (it as Number).toLong().toInt() }
                ?: 0
        }

        internal fun summarizeResult(result: Any?): String {
            return when (result) {
                null -> "null"
                is Int -> "int=$result"
                is Long -> "long=$result"
                is Boolean -> "bool=$result"
                is String -> "str(len=${result.length})"
                is ComponentName -> "cmp=" + result.flattenToShortString()
                is PackageInfo -> "PackageInfo(${result.packageName})"
                is ApplicationInfo -> "ApplicationInfo(${result.packageName})"
                is ActivityInfo -> "ActivityInfo(${result.packageName}/${result.name})"
                is List<*> -> "List[${result.size}]"
                is Array<*> -> "Array[${result.size}]"
                else -> {
                    if (result.javaClass.name == "android.content.pm.ParceledListSlice") {
                        try {
                            val list = result.javaClass
                                .getMethod("getList")
                                .invoke(result) as? List<*>
                            "ParceledListSlice[${list?.size}]"
                        } catch (_: Exception) {
                            result.javaClass.simpleName
                        }
                    } else {
                        result.javaClass.simpleName
                    }
                }
            }
        }
    }
}
