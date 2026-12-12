package com.nextvm.core.virtualization.lifecycle

import android.app.Application
import android.content.Context
import android.content.res.Configuration
import android.os.Bundle
import com.nextvm.core.hook.NativeHookBridge
import com.nextvm.core.sandbox.SandboxManager
import com.nextvm.core.services.resource.VirtualResourceManager
import com.nextvm.core.virtualization.guestapp.ApplicationRecord
import com.nextvm.core.virtualization.guestapp.ApplicationRegistry
import com.nextvm.core.virtualization.guestapp.GuestApplicationBinder
import com.nextvm.core.virtualization.guestapp.GuestApplicationCreator
import timber.log.Timber
import javax.inject.Inject
import javax.inject.Singleton

/**
 * guest Application 生命周期的门面：bind 委托 [GuestApplicationBinder]，记录与回调委托 [ApplicationRegistry]。
 * 说明：docs/代码镜像/core/virtualization/lifecycle/VirtualApplicationManager.md
 */
@Singleton
class VirtualApplicationManager @Inject constructor(
    resourceManager: VirtualResourceManager,
    nativeHookBridge: NativeHookBridge,
    sandboxManager: SandboxManager,
) {

    companion object {
        private const val TAG = "VAppLifecycle"
    }

    private var initialized = false

    private val registry = ApplicationRegistry()
    private val creator = GuestApplicationCreator(registry)
    private val binder = GuestApplicationBinder(
        resourceManager = resourceManager,
        nativeHookBridge = nativeHookBridge,
        sandboxManager = sandboxManager,
        registry = registry,
        creator = creator,
    )

    fun initialize(context: Context) {
        if (initialized) return
        initialized = true
        Timber.tag(TAG).i("VirtualApplicationManager initialized — Application lifecycle ready")
    }

    /** 镜像 `ActivityThread.handleBindApplication()`：见 [GuestApplicationBinder.bindApplication]。 */
    fun bindApplication(
        instanceId: String,
        packageName: String,
        applicationClassName: String?,
        apkPath: String,
        classLoader: ClassLoader,
        virtualContext: Context,
        providerNames: List<String> = emptyList(),
        providerAuthorities: Map<String, String> = emptyMap(),
        providerMetaData: Map<String, Bundle> = emptyMap(),
        frameworkLoadedApk: Any? = null
    ): Application? = binder.bindApplication(
        instanceId = instanceId,
        packageName = packageName,
        applicationClassName = applicationClassName,
        apkPath = apkPath,
        classLoader = classLoader,
        virtualContext = virtualContext,
        providerNames = providerNames,
        providerAuthorities = providerAuthorities,
        providerMetaData = providerMetaData,
        frameworkLoadedApk = frameworkLoadedApk,
    )

    /** 终止 guest Application（先 provider.shutdown，再 onTerminate，最后注销记录）。 */
    fun terminateApplication(instanceId: String) = registry.terminate(instanceId)

    fun onConfigurationChanged(instanceId: String, newConfig: Configuration) =
        registry.onConfigurationChanged(instanceId, newConfig)

    fun onLowMemory(instanceId: String) = registry.onLowMemory(instanceId)

    fun onTrimMemory(instanceId: String, level: Int) =
        registry.onTrimMemory(instanceId, level)

    /** Get the Application instance for a guest app */
    fun getApplication(instanceId: String): Application? =
        registry.get(instanceId)?.application

    /** Get the ApplicationRecord for a guest app */
    fun getApplicationRecord(instanceId: String): ApplicationRecord? =
        registry.get(instanceId)

    /** Check if an application is bound and running */
    fun isApplicationRunning(instanceId: String): Boolean {
        val record = registry.get(instanceId) ?: return false
        return ApplicationRegistry.isRunning(record.state)
    }

    /** Get all running application instance IDs */
    fun getRunningInstanceIds(): Set<String> = registry.runningInstanceIds()

    /** Get the number of running applications */
    fun getRunningCount(): Int = registry.runningCount()

    /** Terminate all running applications */
    fun terminateAll() = registry.terminateAll()
}
