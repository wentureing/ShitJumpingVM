package com.nextvm.core.virtualization.guestapp

import android.app.Application
import android.content.res.Configuration
import timber.log.Timber
import java.util.concurrent.ConcurrentHashMap

/**
 * guest Application 记录的登记 / 注销 / 生命周期派发（instanceId → ApplicationRecord 的唯一表）。
 * 说明：docs/代码镜像/core/virtualization/guestapp/ApplicationRegistry.md
 */
class ApplicationRegistry {

    companion object {
        private const val TAG = "VAppLifecycle"

        /** bind 入口判据：已登记且未 TERMINATED 才复用旧 Application。 */
        internal fun isReusable(state: ApplicationState): Boolean =
            state != ApplicationState.TERMINATED

        /** 生命周期派发判据：只有 RUNNING 的实例接配置 / 内存回调。 */
        internal fun isRunning(state: ApplicationState): Boolean =
            state == ApplicationState.RUNNING
    }

    private val applications = ConcurrentHashMap<String, ApplicationRecord>()

    fun get(instanceId: String): ApplicationRecord? = applications[instanceId]

    /** 按 Application 实例反查记录（bind 幂等与诊断回调共用）。 */
    fun getByApplication(target: Application): ApplicationRecord? =
        applications.values.firstOrNull { it.application === target }

    fun put(record: ApplicationRecord) {
        applications[record.instanceId] = record
    }

    fun remove(instanceId: String): ApplicationRecord? = applications.remove(instanceId)

    fun size(): Int = applications.size

    fun instanceIds(): List<String> = applications.keys.toList()

    fun runningInstanceIds(): Set<String> = applications.entries
        .filter { isRunning(it.value.state) }
        .map { it.key }
        .toSet()

    fun runningCount(): Int = applications.values.count { isRunning(it.state) }

    /**
     * 终止一个 guest Application：先 shutdown 它的 ContentProvider，再 onTerminate()，最后注销记录。
     * 任何异常只记录不抛出 —— 终止路径不允许因为 guest 代码抛错而半途中断。
     */
    fun terminate(instanceId: String) {
        val record = applications[instanceId] ?: run {
            Timber.tag(TAG).w("No Application record found for $instanceId")
            return
        }

        Timber.tag(TAG).i("Terminating application for ${record.packageName} ($instanceId)")

        try {
            // Shut down ContentProviders first
            for (provider in record.contentProviders) {
                try {
                    provider.shutdown()
                } catch (e: Exception) {
                    Timber.tag(TAG).w(e, "Error shutting down provider: ${provider.javaClass.name}")
                }
            }
            record.contentProviders.clear()

            // Call Application.onTerminate()
            try {
                record.application.onTerminate()
            } catch (e: Exception) {
                Timber.tag(TAG).w(e, "Application.onTerminate() threw exception")
            }

            record.state = ApplicationState.TERMINATED
            Timber.tag(TAG).i("Application terminated for ${record.packageName}")
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error terminating application for $instanceId")
        } finally {
            applications.remove(instanceId)
        }
    }

    fun onConfigurationChanged(instanceId: String, newConfig: Configuration) {
        val record = applications[instanceId] ?: return
        if (!isRunning(record.state)) return

        try {
            record.application.onConfigurationChanged(newConfig)
            Timber.tag(TAG).d("Configuration changed for ${record.packageName}")
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error dispatching config change to ${record.packageName}")
        }
    }

    fun onLowMemory(instanceId: String) {
        val record = applications[instanceId] ?: return
        if (!isRunning(record.state)) return

        try {
            record.application.onLowMemory()
            Timber.tag(TAG).d("onLowMemory dispatched to ${record.packageName}")
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "Error dispatching onLowMemory")
        }
    }

    fun onTrimMemory(instanceId: String, level: Int) {
        val record = applications[instanceId] ?: return
        if (!isRunning(record.state)) return

        try {
            record.application.onTrimMemory(level)
            Timber.tag(TAG).d("onTrimMemory($level) dispatched to ${record.packageName}")
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "Error dispatching onTrimMemory")
        }
    }

    fun terminateAll() {
        Timber.tag(TAG).i("Terminating all ${applications.size} applications")
        for (id in instanceIds()) {
            terminate(id)
        }
    }
}
