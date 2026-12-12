package com.nextvm.core.virtualization.guestapp

import android.app.Application
import android.content.ContentProvider

/**
 * 一个活着的 guest Application 的记录（实例、类加载器、provider、装配阶段）。
 * 说明：docs/代码镜像/core/virtualization/guestapp/ApplicationRecord.md
 */
data class ApplicationRecord(
    val instanceId: String,
    val packageName: String,
    val application: Application,
    val classLoader: ClassLoader,
    val applicationClassName: String?,
    val contentProviders: MutableList<ContentProvider> = mutableListOf(),
    val startTime: Long = System.currentTimeMillis(),
    var state: ApplicationState = ApplicationState.CREATED
)

/** guest Application 的装配阶段；`TERMINATED` 之后同一 instanceId 可重新 bind。 */
enum class ApplicationState {
    CREATED,
    ATTACHED,
    PROVIDERS_INSTALLED,
    RUNNING,
    TERMINATED
}
