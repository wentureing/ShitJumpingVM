package com.nextvm.core.virtualization.engine.orchestrate

import android.content.Intent

/**
 * 把 [LaunchIntentSpec] 填成启动 stub 的 Intent（P2-3 块 2-b）。
 *
 * 只做映射：extras 的唯一来源是 `spec.extras()`。
 * 镜像文档：`docs/代码镜像/core/virtualization/engine/LaunchIntentBuilder.md`
 */
object LaunchIntentBuilder {

    fun build(hostPackage: String, spec: LaunchIntentSpec): Intent =
        Intent().apply {
            setClassName(hostPackage, spec.stubClass)
            spec.extras().forEach { (k, v) ->
                when (v) {
                    is Int -> putExtra(k, v)
                    is String -> putExtra(k, v)
                    else -> error("unsupported extra type: ${v::class.java.name}")
                }
            }
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
}
