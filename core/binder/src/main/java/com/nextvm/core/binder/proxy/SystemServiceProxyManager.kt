package com.nextvm.core.binder.proxy

import android.content.Context
import android.os.Environment
import com.nextvm.core.common.DebugFlags
import com.nextvm.core.common.findField
import com.nextvm.core.model.DeviceProfile
import com.nextvm.core.model.NetworkPolicy
import com.nextvm.core.model.VirtualConstants
import com.nextvm.core.model.identity.DeviceIdentifierApi
import com.nextvm.core.model.identity.DeviceIdentifierPolicy
import com.nextvm.core.model.identity.IdentifierOutcome
import timber.log.Timber
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import javax.inject.Inject
import javax.inject.Singleton

/**
 * SystemServiceProxyManager — Central manager for ALL system service proxies.
 *
 * Installs Java dynamic proxies on system service singletons via reflection.
 * Each proxy intercepts IPC calls from virtual apps and redirects them
 * through the virtual engine.
 *
 * Installation pattern per service:
 *   1. ServiceManager.getService(name) → IBinder
 *   2. IXxxManager.Stub.asInterface(binder) → original interface
 *   3. Proxy.newProxyInstance() with our InvocationHandler
 *   4. Replace the cached singleton field with our proxy
 */
@Singleton
class SystemServiceProxyManager @Inject constructor() {

    companion object {
        private const val TAG = "SvcProxyMgr"

        // Service names matching Context.XXX_SERVICE constants
        const val SERVICE_NOTIFICATION = "notification"
        const val SERVICE_LOCATION = "location"
        const val SERVICE_TELEPHONY = "phone"
        const val SERVICE_CONNECTIVITY = "connectivity"
        const val SERVICE_ALARM = "alarm"
        const val SERVICE_CLIPBOARD = "clipboard"
        const val SERVICE_ACCOUNT = "account"
        const val SERVICE_WINDOW = "window"
        const val SERVICE_AUDIO = "audio"
        const val SERVICE_JOB_SCHEDULER = "jobscheduler"
        const val SERVICE_CAMERA = "camera"
        const val SERVICE_SENSOR = "sensorservice"
        const val SERVICE_BLUETOOTH = "bluetooth_manager"
        const val SERVICE_WIFI = "wifi"
        const val SERVICE_DOWNLOAD = "download"
        const val SERVICE_STORAGE = "storage"
        const val SERVICE_POWER = "power"
        const val SERVICE_DEVICE_POLICY = "device_policy"
        const val SERVICE_USER = "user"
        const val SERVICE_VIBRATOR = "vibrator"
        const val SERVICE_DISPLAY = "display"
        const val SERVICE_INPUT_METHOD = "input_method"
        const val SERVICE_ACCESSIBILITY = "accessibility"
        const val SERVICE_WALLPAPER = "wallpaper"
        const val SERVICE_MEDIA_SESSION = "media_session"
        const val SERVICE_APP_OPS = "appops"
        const val SERVICE_USAGE_STATS = "usagestats"
        const val SERVICE_NETWORK_STATS = "netstats"
        const val SERVICE_PRINT = "print"
        const val SERVICE_MIDI = "midi"
        const val SERVICE_NSD = "servicediscovery"
        const val SERVICE_SEARCH = "search"
        const val SERVICE_SHORTCUT = "shortcut"
        const val SERVICE_CROSS_PROFILE = "crossprofileapps"
        const val SERVICE_DEVICE_IDENTIFIERS = "device_identifiers"
    }

    // Virtual app tracking
    private val virtualPackages = mutableSetOf<String>()
    private val instanceToPackage = mutableMapOf<String, String>()
    private val packageToSlot = mutableMapOf<String, Int>()

    // GMS router — provides per-instance virtual Google accounts for isolation
    @Volatile
    internal var gmsRouter: com.nextvm.core.model.GmsServiceRouter? = null

    /**
     * Set the GMS router to enable per-instance Google account isolation.
     * Called by VirtualEngine after GMS manager is initialized.
     */
    fun setGmsRouter(router: com.nextvm.core.model.GmsServiceRouter) {
        gmsRouter = router
        Timber.tag(TAG).i("GMS router connected to SystemServiceProxyManager (account isolation enabled)")
    }

    // Device profiles per instance
    private val deviceProfiles = mutableMapOf<String, DeviceProfile>()

    // Network policies per instance
    private val networkPolicies = mutableMapOf<String, NetworkPolicy>()

    // GPS spoofing data per instance: instanceId -> (lat, lng)
    private val spoofedLocations = mutableMapOf<String, Pair<Double, Double>>()

    // Per-app clipboard isolation: instanceId -> ClipData-like storage
    private val clipboardStore = mutableMapOf<String, Any?>()

    // Track installed proxies
    private val installedProxies = mutableSetOf<String>()

    // Original service references
    private val originalServices = mutableMapOf<String, Any>()

    // Proxy handler references
    private val proxyHandlers = mutableMapOf<String, InvocationHandler>()

    // PID to instanceId mapping for identifying virtual callers
    private val pidToInstance = mutableMapOf<Int, String>()

    // Application context for proxy operations (set during installAllProxies)
    private var appContext: Context? = null

    /**
     * Register a virtual app for proxy interception.
     */
    fun registerVirtualApp(
        packageName: String,
        instanceId: String,
        processSlot: Int,
        deviceProfile: DeviceProfile? = null,
        networkPolicy: NetworkPolicy = NetworkPolicy.FULL_ACCESS
    ) {
        virtualPackages.add(packageName)
        instanceToPackage[instanceId] = packageName
        packageToSlot[packageName] = processSlot
        deviceProfile?.let { deviceProfiles[instanceId] = it }
        networkPolicies[instanceId] = networkPolicy
        Timber.tag(TAG).d("Registered virtual app: $packageName (instance=$instanceId, slot=$processSlot)")
    }

    /**
     * Unregister a virtual app.
     */
    fun unregisterVirtualApp(packageName: String, instanceId: String) {
        virtualPackages.remove(packageName)
        instanceToPackage.remove(instanceId)
        packageToSlot.remove(packageName)
        deviceProfiles.remove(instanceId)
        networkPolicies.remove(instanceId)
        spoofedLocations.remove(instanceId)
        clipboardStore.remove(instanceId)
        Timber.tag(TAG).d("Unregistered virtual app: $packageName")
    }

    /**
     * Map a PID to a virtual instance (call when starting a guest process).
     */
    fun registerProcessPid(pid: Int, instanceId: String) {
        pidToInstance[pid] = instanceId
    }

    fun unregisterProcessPid(pid: Int) {
        pidToInstance.remove(pid)
    }

    /**
     * Set spoofed GPS location for a virtual app instance.
     */
    fun setSpoofedLocation(instanceId: String, lat: Double, lng: Double) {
        spoofedLocations[instanceId] = Pair(lat, lng)
    }

    /**
     * Set network policy for a virtual app instance.
     */
    fun setNetworkPolicy(instanceId: String, policy: NetworkPolicy) {
        networkPolicies[instanceId] = policy
    }

    /**
     * Install ALL priority-grouped proxies.
     */
    fun installAllProxies(context: Context) {
        appContext = context
        Timber.tag(TAG).i("Installing system service proxies...")

        // Priority 1 — Must have
        installNotificationProxy(context)
        installLocationProxy(context)
        installTelephonyProxy(context)
        installDeviceIdentifiersProxy()
        installConnectivityProxy(context)
        installAlarmProxy(context)
        installClipboardProxy(context)
        installAccountProxy(context)

        // Priority 2 — Important
        installWindowProxy(context)
        installAudioProxy(context)
        installJobSchedulerProxy(context)

        // Priority 3 — Extended coverage
        installSensorProxy(context)
        installCameraProxy(context)
        installWifiProxy(context)
        installBluetoothProxy(context)
        installDownloadProxy(context)
        installInputMethodProxy(context)
        installStorageProxy(context)
        installDisplayProxy(context)
        installPowerProxy(context)
        installVibratorProxy(context)
        installUsageStatsProxy(context)
        installKeyguardProxy(context)
        installAppOpsProxy(context)
        installUserManagerProxy(context)

        // Priority 4 — Additional coverage
        installDevicePolicyProxy(context)
        installAccessibilityProxy(context)
        installMediaSessionProxy(context)
        installNetworkStatsProxy(context)
        installShortcutProxy(context)
        installWallpaperProxy(context)

        Timber.tag(TAG).i("Installed ${installedProxies.size} system service proxies")

        // Deferred retry for ALL services that failed (common in child processes
        // where some IBinder entries aren't cached yet at init time)
        val allPossibleServices = listOf<Pair<String, () -> Unit>>(
            SERVICE_STORAGE to { installStorageProxy(context) },
            SERVICE_CAMERA to { installCameraProxy(context) },
            SERVICE_DOWNLOAD to { installDownloadProxy(context) },
            SERVICE_VIBRATOR to { installVibratorProxy(context) },
            SERVICE_POWER to { installPowerProxy(context) },
            SERVICE_DISPLAY to { installDisplayProxy(context) },
            SERVICE_WIFI to { installWifiProxy(context) },
            SERVICE_BLUETOOTH to { installBluetoothProxy(context) },
            SERVICE_INPUT_METHOD to { installInputMethodProxy(context) },
            SERVICE_USAGE_STATS to { installUsageStatsProxy(context) },
            SERVICE_APP_OPS to { installAppOpsProxy(context) },
            SERVICE_USER to { installUserManagerProxy(context) },
        )
        val failedServices = allPossibleServices.filter { (name, _) -> name !in installedProxies }

        if (failedServices.isNotEmpty()) {
            val names = failedServices.map { it.first }
            Timber.tag(TAG).d("Deferred retry scheduled for: $names")
            android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
                for ((name, installer) in failedServices) {
                    if (name !in installedProxies) {
                        try { installer() } catch (e: Exception) {
                            Timber.tag(TAG).w("Deferred retry failed for $name: ${e.message}")
                        }
                    }
                }
                Timber.tag(TAG).d("After deferred retry: ${installedProxies.size} proxies installed")

                // Second retry at 5 seconds for anything still missing
                val stillFailed = failedServices.filter { (name, _) -> name !in installedProxies }
                if (stillFailed.isNotEmpty()) {
                    Timber.tag(TAG).d("Second deferred retry for: ${stillFailed.map { it.first }}")
                    android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
                        for ((name, installer) in stillFailed) {
                            if (name !in installedProxies) {
                                try { installer() } catch (_: Exception) {}
                            }
                        }
                        Timber.tag(TAG).d("Final proxy count: ${installedProxies.size}")
                    }, 3000L)
                }
            }, 2000L)
        }
    }

    /**
     * Check if the calling PID belongs to a virtual app.
     */
    /**
     * Get the application context for proxy operations.
     */
    fun getAppContext(): Context? = appContext

    /**
     * Get the process slot assigned to a virtual app instance.
     */
    fun getSlotForInstance(instanceId: String): Int? {
        val packageName = instanceToPackage[instanceId] ?: return null
        return packageToSlot[packageName]
    }

    /**
     * 调用方（pid）是不是虚拟 app。
     *
     * **`pidToInstance` 从未被填**（`registerProcessPid` 无调用者，见 `ShortcutProbe` 的注释），
     * 所以集合查不到任何东西；本进程调用时退回**自进程判定**（与 [isVirtualPackage] 同一口径）。
     * 跨进程（`callingPid != myPid`）仍依赖该表，当前恒 false。
     */
    fun isVirtualCall(callingPid: Int): Boolean {
        if (pidToInstance.containsKey(callingPid)) return true
        val myPid = myPidOrNull() ?: return false
        if (callingPid != myPid) return false
        return currentGuestPackage() != null
    }

    /**
     * 调用方是不是虚拟 app（pid 判定 + 参数字符串兜底）。
     *
     * 参数兜底同样补上"等于当前 guest 包名"——`virtualPackages` 是空表。
     */
    fun isVirtualCallOrArgs(callingPid: Int, args: Array<out Any>?): Boolean {
        if (isVirtualCall(callingPid)) return true
        if (args == null) return false
        val self = currentGuestPackage()
        return args.any { it is String && (virtualPackages.contains(it) || it == self) }
    }

    /**
     * pid → instanceId。本进程返回 [currentGuestPackage]（`pidToInstance` 为空表）。
     *
     * 注意：返回的是**包名**而非 `<pkg>_<ts>`；单实例下两者等价，多实例恢复时改用
     * `VirtualCallerResolver.currentInstanceId()`。
     */
    fun getInstanceForPid(pid: Int): String? {
        pidToInstance[pid]?.let { return it }
        val myPid = myPidOrNull() ?: return null
        return if (pid == myPid) currentGuestPackage() else null
    }

    /** 当前进程的 guest instanceId（getInstanceForPid；多实例时要靠 pidToInstance 填表）。 */
    fun currentGuestInstanceId(): String? {
        val myPid = myPidOrNull() ?: return null
        return getInstanceForPid(myPid)
    }

    /**
     * guest 权限视图判定（供系统服务代理用：wifi.mac 等）。
     * 取不到 guest/requested 时保守返回 true（不因查询失败把 app 弄坏）。
     */
    internal fun guestPermissionGranted(permission: String): Boolean {
        val pkg = currentGuestPackage() ?: return true
        val ctx = appContext ?: return true
        val requested: List<String> = try {
            ctx.packageManager.getPackageInfo(
                pkg, android.content.pm.PackageManager.GET_PERMISSIONS
            ).requestedPermissions?.toList() ?: emptyList()
        } catch (_: Throwable) {
            return true
        }
        val decision = com.nextvm.core.binder.proxy.identity.GuestPermissionDecision(ctx)
        decision.noteUsed(pkg, permission)
        return decision.decide(
            packageName = pkg,
            permission = permission,
            instanceId = currentGuestInstanceId(),
            declaredPermissions = requested
        ).granted
    }

    /**
     * `android.os.Process.myPid()` 的安全包装。
     *
     * 纯 JVM 单测里 `android.os.Process` 是 android.jar 的 stub，直接调用会抛
     * `RuntimeException("Stub!")` ⇒ 必须兜住，否则"查表为空"的正常路径会变成崩溃。
     */
    private fun myPidOrNull(): Int? =
        runCatching { android.os.Process.myPid() }.getOrNull()

    /**
     * Check if a package is virtual.
     */
    /**
     * 这个包名是不是"当前 guest 的包名"。
     *
     * **原实现只看 `virtualPackages`，而那个集合永远是空的** ——
     * `SystemServiceProxyManager.registerVirtualApp` 从未被任何地方调用
     * （`VirtualEngine` 调的是 `binderProxyManager.registerVirtualApp`，是另一个类）。
     * ⇒ 任何 `isVirtualPackage` gate 永远不通过，通知/媒体等代理的包名改写从未生效。
     * 这正是 v112 注释里写的 "virtualPackages is never filled either"。
     *
     * **修复**：集合仍先查（若将来有人填就能命中），未命中时退回到**进程名判断**
     * （guest 进程名已被 `setArgV0` 改成 guest 包名；容器主进程名是宿主，故返回 false）。
     */
    fun isVirtualPackage(packageName: String): Boolean {
        if (virtualPackages.contains(packageName)) return true
        val self = currentGuestPackage() ?: return false
        return packageName == self
    }

    /**
     * 当前进程的 guest 包名（非 guest 进程返回 null）。
     *
     * 可靠来源：guest 进程名已被 `setArgV0` 改成 guest 包名
     * （见 `docs/架构/架构-进程名与包名身份模型.md` §二）。
     */
    fun currentGuestPackage(): String? {
        val name = currentProcessName() ?: return null
        if (name == VirtualConstants.HOST_PACKAGE) return null
        // 子进程形如 `<pkg>:suffix`，取段前
        val packageName = name.substringBefore(':')
        return packageName.ifEmpty { null }
    }

    /** `Application.getProcessName()` 是 API 28+；26/27 走 `ActivityThread.currentProcessName()` 反射。 */
    private fun currentProcessName(): String? = runCatching {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
            android.app.Application.getProcessName()
        } else {
            val at = Class.forName("android.app.ActivityThread")
            val m = at.getDeclaredMethod("currentProcessName")
            m.isAccessible = true
            m.invoke(null) as? String
        }
    }.getOrNull()

    /**
     * 把"当前 guest 的包名"改写成宿主；其它字符串原样返回。
     *
     * 替代 `if (isVirtualPackage(s)) s = HOST_PACKAGE` 的旧写法。
     */
    fun rewriteSelfPackage(s: String?): String? {
        if (s == null) return null
        val self = currentGuestPackage() ?: return s
        return if (s == self) VirtualConstants.HOST_PACKAGE else s
    }

    /**
     * Get device profile for a specific instance.
     */
    fun getDeviceProfile(instanceId: String): DeviceProfile? = deviceProfiles[instanceId]

    /**
     * Alias for isVirtualCall — used by BaseServiceProxy.
     */
    fun isVirtualApp(callingPid: Int): Boolean = isVirtualCall(callingPid)

    /**
     * Check if any args contain a virtual package name.
     */
    fun hasVirtualPackageInArgs(args: Array<out Any>?): Boolean {
        if (args == null) return false
        return args.any { it is String && virtualPackages.contains(it) }
    }

    // ====================================================================
    // Generic proxy installation via ServiceManager cache
    // ====================================================================

    /**
     * Map our service constants to actual ServiceManager registered names.
     * Context.XXX_SERVICE constants differ from ServiceManager keys for some services.
     */
    private fun resolveServiceManagerName(serviceName: String): String {
        return when (serviceName) {
            SERVICE_STORAGE -> "mount"                  // IStorageManager is registered as "mount"
            SERVICE_CAMERA -> "media.camera"            // ICameraService is registered as "media.camera"
            SERVICE_VIBRATOR -> if (android.os.Build.VERSION.SDK_INT >= 31) "vibrator_manager" else "vibrator"
            SERVICE_APP_OPS -> "appops"
            SERVICE_USAGE_STATS -> "usagestats"
            SERVICE_INPUT_METHOD -> "input_method"
            SERVICE_DISPLAY -> "display"
            SERVICE_POWER -> "power"
            SERVICE_BLUETOOTH -> "bluetooth_manager"
            SERVICE_WIFI -> "wifi"
            else -> serviceName
        }
    }

    /**
     * Force a service to initialize by accessing it via Context, which
     * triggers the system to cache the IBinder in ServiceManager.sCache.
     */
    private fun forceServiceInit(serviceName: String) {
        try {
            val ctx = appContext ?: return
            when (serviceName) {
                SERVICE_STORAGE -> ctx.getSystemService(Context.STORAGE_SERVICE)
                SERVICE_CAMERA -> ctx.getSystemService(Context.CAMERA_SERVICE)
                SERVICE_VIBRATOR -> ctx.getSystemService(Context.VIBRATOR_SERVICE)
                SERVICE_POWER -> ctx.getSystemService(Context.POWER_SERVICE)
                SERVICE_DISPLAY -> ctx.getSystemService(Context.DISPLAY_SERVICE)
                SERVICE_WIFI -> ctx.getSystemService(Context.WIFI_SERVICE)
                SERVICE_BLUETOOTH -> ctx.getSystemService(Context.BLUETOOTH_SERVICE)
                SERVICE_INPUT_METHOD -> ctx.getSystemService(Context.INPUT_METHOD_SERVICE)
                SERVICE_USAGE_STATS -> ctx.getSystemService(Context.USAGE_STATS_SERVICE)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).d("forceServiceInit($serviceName) failed: ${e.message}")
        }
    }

    /**
     * Install a proxy on a service obtained through ServiceManager's sCache.
     * This is the generic approach that works for most services.
     *
     * Installation works by:
     * 1. Getting the real IBinder from ServiceManager
     * 2. Creating an interface proxy via Proxy.newProxyInstance()
     * 3. Creating a ServiceBinderWrapper that returns our proxy from queryLocalInterface()
     * 4. Replacing the entry in ServiceManager.sCache so future Stub.asInterface() calls
     *    return our intercepting proxy instead of the real service.
     */
    /**
     * 反射查找结果缓存（`installAllProxies` 装 35 个代理时，`Class.forName` /
     * `getDeclaredMethod` 会被重复执行 140+ 次）。
     *
     * 为什么安全：`ServiceManager` / `IBinder` / 各 AIDL `Stub` 的类与方法在一次进程生命周期内不变。
     * `Method` 对象跨线程调用 `invoke` 是安全的（`isAccessible` 只设一次）。
     */
    private class ProxyRefs(
        val interfaceClass: Class<*>,
        val stubClass: Class<*>,
        val asInterfaceMethod: Method,
        val descriptor: String,
    )

    private object ReflectionCache {
        val serviceManagerClass: Class<*> by lazy { Class.forName("android.os.ServiceManager") }
        val getServiceMethod: Method by lazy {
            serviceManagerClass.getDeclaredMethod("getService", String::class.java)
                .also { it.isAccessible = true }
        }
        val ibinderClass: Class<*> by lazy { Class.forName("android.os.IBinder") }
        private val refs = java.util.concurrent.ConcurrentHashMap<String, ProxyRefs>()

        fun refs(interfaceClassName: String): ProxyRefs = refs.getOrPut(interfaceClassName) {
            val iface = Class.forName(interfaceClassName)
            val stub = Class.forName("$interfaceClassName\$Stub")
            val asInterface = stub.getDeclaredMethod("asInterface", ibinderClass)
                .also { it.isAccessible = true }
            val desc = try {
                val f = stub.getDeclaredField("DESCRIPTOR")
                f.isAccessible = true
                f.get(null) as? String ?: interfaceClassName
            } catch (_: Exception) {
                interfaceClassName
            }
            ProxyRefs(iface, stub, asInterface, desc)
        }
    }

    private fun installViaServiceManagerCache(
        serviceName: String,
        interfaceClassName: String,
        handler: (original: Any) -> InvocationHandler
    ): Boolean {
        return try {
            // Resolve the actual ServiceManager name (may differ from our constant)
            val smName = resolveServiceManagerName(serviceName)

            // Get the IBinder from ServiceManager
            val getServiceMethod = ReflectionCache.getServiceMethod
            var binder = getServiceMethod.invoke(null, smName) as? android.os.IBinder

            // If not available, try forcing initialization via context
            if (binder == null && appContext != null) {
                forceServiceInit(serviceName)
                binder = getServiceMethod.invoke(null, smName) as? android.os.IBinder
            }

            if (binder == null) {
                Timber.tag(TAG).w("Service not available: $serviceName (SM name: $smName)")
                return false
            }

            // Convert IBinder to the AIDL interface via Stub.asInterface()
            // 类/方法/描述符全部走 ReflectionCache（35 个代理共享）
            val refs = ReflectionCache.refs(interfaceClassName)
            val originalService = refs.asInterfaceMethod.invoke(null, binder)
                ?: run {
                    Timber.tag(TAG).w("Could not get interface for: $serviceName")
                    return false
                }

            // Save original
            originalServices[serviceName] = originalService

            // Create handler
            val proxyHandler = handler(originalService)
            proxyHandlers[serviceName] = proxyHandler

            // Create dynamic proxy implementing the AIDL interface
            val proxy = Proxy.newProxyInstance(
                refs.interfaceClass.classLoader,
                arrayOf(refs.interfaceClass),
                proxyHandler
            )

            // Get the interface descriptor for ServiceBinderWrapper
            val descriptor = refs.descriptor

            // Create a ServiceBinderWrapper and replace in ServiceManager.sCache
            val binderWrapper = ServiceBinderWrapper(binder, proxy, descriptor)
            val sCacheField = findField(ReflectionCache.serviceManagerClass, "sCache")
                ?: ReflectionCache.serviceManagerClass.getDeclaredField("sCache")
            sCacheField.isAccessible = true
            @Suppress("UNCHECKED_CAST")
            val cache = sCacheField.get(null) as? MutableMap<String, Any?>
            if (cache != null) {
                cache[smName] = binderWrapper
                Timber.tag(TAG).d("Replaced sCache[$smName] with ServiceBinderWrapper")
            } else {
                Timber.tag(TAG).w("ServiceManager.sCache not accessible for $serviceName")
            }

            installedProxies.add(serviceName)
            Timber.tag(TAG).i("Proxy installed for: $serviceName")
            true
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to install proxy for: $serviceName")
            false
        }
    }

    /**
     * Install proxy via a manager class's private static singleton field.
     * This is the preferred approach for common managers.
     */
    @Suppress("UnusedPrivateMember")
    // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
    private fun installViaSingleton(
        managerClassName: String,
        singletonFieldName: String,
        interfaceClassName: String,
        serviceName: String,
        handler: (original: Any) -> InvocationHandler
    ): Boolean {
        return try {
            val managerClass = Class.forName(managerClassName)
            val singletonField = findField(managerClass, singletonFieldName)
                ?: run {
                    Timber.tag(TAG).w("Field $singletonFieldName not found on $managerClassName")
                    return false
                }
            singletonField.isAccessible = true
            val singleton = singletonField.get(null)

            if (singleton == null) {
                Timber.tag(TAG).w("Singleton is null for $managerClassName.$singletonFieldName")
                return false
            }

            // Determine if it's an android.util.Singleton or a plain field
            val singletonClassName = singleton::class.java.name
            if (singletonClassName.contains("Singleton")) {
                // It's an android.util.Singleton<T>
                val singletonClass = Class.forName("android.util.Singleton")
                val instanceField = findField(singletonClass, "mInstance")
                    ?: singletonClass.getDeclaredField("mInstance")
                instanceField.isAccessible = true

                // Force initialization
                val getMethod = singletonClass.getDeclaredMethod("get")
                getMethod.isAccessible = true
                val original = getMethod.invoke(singleton)
                    ?: run {
                        Timber.tag(TAG).w("Original service is null for $serviceName")
                        return false
                    }

                originalServices[serviceName] = original

                val proxyHandler = handler(original)
                proxyHandlers[serviceName] = proxyHandler

                val interfaceClass = Class.forName(interfaceClassName)
                val proxy = Proxy.newProxyInstance(
                    interfaceClass.classLoader,
                    arrayOf(interfaceClass),
                    proxyHandler
                )

                instanceField.set(singleton, proxy)
            } else {
                // It's a direct static field reference
                val original = singleton
                originalServices[serviceName] = original

                val proxyHandler = handler(original)
                proxyHandlers[serviceName] = proxyHandler

                val interfaceClass = Class.forName(interfaceClassName)
                val proxy = Proxy.newProxyInstance(
                    interfaceClass.classLoader,
                    arrayOf(interfaceClass),
                    proxyHandler
                )

                singletonField.set(null, proxy)
            }

            installedProxies.add(serviceName)
            Timber.tag(TAG).i("Proxy installed via singleton: $serviceName")
            true
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to install singleton proxy for: $serviceName")
            false
        }
    }

    /**
     * Install proxy by replacing the service field on a manager obtained from Context.
     */
    private fun installViaManagerField(
        context: Context,
        systemServiceName: String,
        serviceFieldName: String,
        interfaceClassName: String,
        handler: (original: Any) -> InvocationHandler
    ): Boolean {
        return try {
            val manager = context.getSystemService(systemServiceName)
                ?: run {
                    Timber.tag(TAG).w("Manager not available: $systemServiceName")
                    return false
                }

            val managerClass = manager::class.java
            val serviceField = findField(managerClass, serviceFieldName)
                ?: run {
                    Timber.tag(TAG).w("Field $serviceFieldName not found on ${managerClass.name}")
                    return false
                }
            serviceField.isAccessible = true
            val original = serviceField.get(manager)
                ?: run {
                    Timber.tag(TAG).w("Service field is null: $serviceFieldName")
                    return false
                }

            originalServices[systemServiceName] = original

            val proxyHandler = handler(original)
            proxyHandlers[systemServiceName] = proxyHandler

            val interfaceClass = Class.forName(interfaceClassName)
            val proxy = Proxy.newProxyInstance(
                interfaceClass.classLoader,
                arrayOf(interfaceClass),
                proxyHandler
            )

            serviceField.set(manager, proxy)

            installedProxies.add(systemServiceName)
            Timber.tag(TAG).i("Proxy installed via manager field: $systemServiceName")
            true
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to install proxy via manager: $systemServiceName")
            false
        }
    }

    // ====================================================================
    // Priority 1 — Must-have service proxies
    // ====================================================================

    private fun installNotificationProxy(context: Context) {
        try {
            val nmClass = Class.forName("android.app.NotificationManager")
            val sServiceField = findField(nmClass, "sService")
                ?: run {
                    Timber.tag(TAG).w("NotificationManager.sService field not found")
                    return
                }
            sServiceField.isAccessible = true
            val original = sServiceField.get(null)

            if (original == null) {
                // Force initialization: get the service, then get the internal binder
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE)
                        as? android.app.NotificationManager
                // On Android 8+, calling getNotificationChannels() forces sService init
                try { nm?.notificationChannels } catch (_: Exception) {}
                val retryOriginal = sServiceField.get(null)
                if (retryOriginal == null) {
                    Timber.tag(TAG).d("NotificationManager.sService deferred — will proxy on first use")
                    // Register for deferred proxy installation.
                    // **返回 Boolean**：只有真的装上才允许从 deferredProxies 移除，
                    // 否则"sService 仍是 null"这一趟会把机会永久丢掉（guest 进程尤其明显：
                    // installDeferredProxies 原先只在 launch() 里调，而 launch 跑在容器主进程）。
                    deferredProxies["notification"] = {
                        try {
                            val svc = sServiceField.get(null)
                            if (svc != null) {
                                installNotificationProxyInternal(sServiceField, svc)
                                true
                            } else {
                                false
                            }
                        } catch (e: Exception) {
                            Timber.tag(TAG).w("Deferred notification proxy failed: ${e.message}")
                            false
                        }
                    }
                    return
                }
                installNotificationProxyInternal(sServiceField, retryOriginal)
            } else {
                installNotificationProxyInternal(sServiceField, original)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to install NotificationManager proxy")
        }
    }

    /**
     * Deferred proxy 安装器：**返回 `true` 才表示"这次真的装上了"**。
     *
     * 返回 `false` 的会被保留，等下一次调用再试（例如 `NotificationManager.sService` 还没初始化）。
     */
    private val deferredProxies = mutableMapOf<String, () -> Boolean>()

    /**
     * 尝试安装所有 deferred proxy。**装成功才移除**（返回 `false` 的留到下次）。
     *
     * 调用点：
     * - `VirtualEngine.launch()` 第 8.5 步（覆盖主进程）
     * - `VirtualEngine.initialize()` 末尾（**覆盖每个 guest 进程** —— 这是 guest 里
     *   `NotificationManager.sService` 还是 null 时唯一能补装的机会）
     */
    fun installDeferredProxies() {
        if (deferredProxies.isEmpty()) return
        val done = mutableListOf<String>()
        for ((name, installer) in deferredProxies) {
            val ok = try {
                installer()
            } catch (_: Exception) {
                false
            }
            if (ok) done.add(name)
        }
        done.forEach { deferredProxies.remove(it) }
        if (done.isNotEmpty()) {
            Timber.tag(TAG).i("Deferred proxies installed: $done")
        }
    }

    private fun installNotificationProxyInternal(field: java.lang.reflect.Field, original: Any) {
        originalServices[SERVICE_NOTIFICATION] = original
        val handler = NotificationManagerProxyHandler(original, this)
        proxyHandlers[SERVICE_NOTIFICATION] = handler

        val interfaceClass = Class.forName("android.app.INotificationManager")
        val proxy = Proxy.newProxyInstance(
            interfaceClass.classLoader,
            arrayOf(interfaceClass),
            handler
        )
        field.set(null, proxy)
        installedProxies.add(SERVICE_NOTIFICATION)
        Timber.tag(TAG).i("NotificationManager proxy installed")
    }

    private fun installLocationProxy(context: Context) {
        installViaManagerField(
            context = context,
            systemServiceName = Context.LOCATION_SERVICE,
            serviceFieldName = "mService",
            interfaceClassName = "android.location.ILocationManager",
            handler = { original -> LocationManagerProxyHandler(original, this) }
        )
    }

    private fun installTelephonyProxy(context: Context) {
        try {
            // Try static field first (may not exist on all Android versions)
            val tmClass = Class.forName("android.telephony.TelephonyManager")
            val sServiceField = try {
                findField(tmClass, "sITelephony")?.also { it.isAccessible = true }
            } catch (_: Exception) {
                null // Field removed in newer Android versions
            }

            val original = sServiceField?.get(null)
            if (original != null) {
                originalServices[SERVICE_TELEPHONY] = original
                val handler = TelephonyManagerProxyHandler(original, this)
                proxyHandlers[SERVICE_TELEPHONY] = handler

                val interfaceClass = Class.forName("com.android.internal.telephony.ITelephony")
                val proxy = Proxy.newProxyInstance(
                    interfaceClass.classLoader,
                    arrayOf(interfaceClass),
                    handler
                )
                sServiceField!!.set(null, proxy)
                installedProxies.add(SERVICE_TELEPHONY)
                Timber.tag(TAG).i("TelephonyManager proxy installed")
            } else {
                // Static field unavailable or null — try ServiceManager cache
                installViaServiceManagerCache(
                    serviceName = SERVICE_TELEPHONY,
                    interfaceClassName = "com.android.internal.telephony.ITelephony",
                    handler = { orig -> TelephonyManagerProxyHandler(orig, this) }
                )
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to install TelephonyManager proxy")
        }
    }

    /** Build.getSerial() → IDeviceIdentifiersPolicyService.getSerialForPackage（AOSP Build.java 已核对）。 */
    private fun installDeviceIdentifiersProxy() {
        try {
            installViaServiceManagerCache(
                serviceName = SERVICE_DEVICE_IDENTIFIERS,
                interfaceClassName = "android.os.IDeviceIdentifiersPolicyService"
            ) { original ->
                object : BaseServiceProxy(original, this, rethrowSecurity = true) {
                    override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                        if (!isVirtual) return invokeOriginalOf(original, method, args)
                        if (method.name == "getSerialForPackage") {
                            val outcome = DeviceIdentifierPolicy.decide(
                                DeviceIdentifierApi.SERIAL,
                                android.os.Build.VERSION.SDK_INT,
                                DeviceIdentifierPolicy.MODE_NULL,
                                android.os.Process.myUid()
                            )
                            if (outcome is IdentifierOutcome.Throws) {
                                svcTrace(
                                    "device_identifiers", method.name, true,
                                    "policy=" + outcome.type, args, null, 1, null
                                )
                                throw SecurityException(outcome.message)
                            }
                        }
                        return invokeOriginalOf(original, method, args)
                    }
                }
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to install device identifiers proxy")
        }
    }

    private fun installConnectivityProxy(context: Context) {
        installViaManagerField(
            context = context,
            systemServiceName = Context.CONNECTIVITY_SERVICE,
            serviceFieldName = "mService",
            interfaceClassName = "android.net.IConnectivityManager",
            handler = { original -> ConnectivityManagerProxyHandler(original, this) }
        )
    }

    private fun installAlarmProxy(context: Context) {
        installViaManagerField(
            context = context,
            systemServiceName = Context.ALARM_SERVICE,
            serviceFieldName = "mService",
            interfaceClassName = "android.app.IAlarmManager",
            handler = { original -> AlarmManagerProxyHandler(original, this) }
        )
    }

    private fun installClipboardProxy(context: Context) {
        try {
            @Suppress("UnusedPrivateProperty")
            // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
            val cbClass = Class.forName("android.content.ClipboardManager")
            val manager = context.getSystemService(Context.CLIPBOARD_SERVICE)
            if (manager != null) {
                val serviceField = findField(manager::class.java, "mService")
                if (serviceField != null) {
                    serviceField.isAccessible = true
                    val original = serviceField.get(manager)
                    if (original != null) {
                        originalServices[SERVICE_CLIPBOARD] = original
                        val handler = ClipboardManagerProxyHandler(original, this)
                        proxyHandlers[SERVICE_CLIPBOARD] = handler

                        val interfaceClass = Class.forName("android.content.IClipboard")
                        val proxy = Proxy.newProxyInstance(
                            interfaceClass.classLoader,
                            arrayOf(interfaceClass),
                            handler
                        )
                        serviceField.set(manager, proxy)
                        installedProxies.add(SERVICE_CLIPBOARD)
                        Timber.tag(TAG).i("ClipboardManager proxy installed")
                    }
                }
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to install ClipboardManager proxy")
        }
    }

    private fun installAccountProxy(context: Context) {
        installViaManagerField(
            context = context,
            systemServiceName = Context.ACCOUNT_SERVICE,
            serviceFieldName = "mService",
            interfaceClassName = "android.accounts.IAccountManager",
            handler = { original -> AccountManagerProxyHandler(original, this) }
        )
    }

    // ====================================================================
    // Priority 2 — Important service proxies
    // ====================================================================

    private fun installWindowProxy(context: Context) {
        try {
            val wmgClass = Class.forName("android.view.WindowManagerGlobal")
            val getInstanceMethod = wmgClass.getDeclaredMethod("getInstance")
            getInstanceMethod.isAccessible = true
            val instance = getInstanceMethod.invoke(null)

            if (instance != null) {
                val serviceField = findField(wmgClass, "mWindowManagerService")
                    ?: findField(wmgClass, "sWindowManagerService")
                if (serviceField != null) {
                    serviceField.isAccessible = true
                    val original = serviceField.get(instance)
                    if (original != null) {
                        originalServices[SERVICE_WINDOW] = original
                        val handler = WindowManagerProxyHandler(original, this)
                        proxyHandlers[SERVICE_WINDOW] = handler

                        val interfaceClass = Class.forName("android.view.IWindowManager")
                        val proxy = Proxy.newProxyInstance(
                            interfaceClass.classLoader,
                            arrayOf(interfaceClass),
                            handler
                        )
                        serviceField.set(instance, proxy)
                        installedProxies.add(SERVICE_WINDOW)
                        Timber.tag(TAG).i("WindowManager proxy installed")
                    }
                }
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to install WindowManager proxy")
        }
    }

    private fun installAudioProxy(context: Context) {
        installViaManagerField(
            context = context,
            systemServiceName = Context.AUDIO_SERVICE,
            serviceFieldName = "mAudioService",
            interfaceClassName = "android.media.IAudioService",
            handler = { original -> AudioManagerProxyHandler(original, this) }
        )
    }

    private fun installJobSchedulerProxy(context: Context) {
        installViaManagerField(
            context = context,
            systemServiceName = Context.JOB_SCHEDULER_SERVICE,
            serviceFieldName = "mBinder",
            interfaceClassName = "android.app.job.IJobScheduler",
            handler = { original -> JobSchedulerProxyHandler(original, this) }
        )
    }

    /**
     * Get the device profile for a calling PID's instance.
     */
    internal fun getDeviceProfileForPid(pid: Int): DeviceProfile? {
        val instanceId = pidToInstance[pid] ?: return null
        return deviceProfiles[instanceId]
    }

    /**
     * Get the network policy for a calling PID's instance.
     */
    internal fun getNetworkPolicyForPid(pid: Int): NetworkPolicy? {
        val instanceId = pidToInstance[pid] ?: return null
        return networkPolicies[instanceId]
    }

    /**
     * Get the spoofed location for a calling PID's instance.
     */
    internal fun getSpoofedLocationForPid(pid: Int): Pair<Double, Double>? {
        val instanceId = pidToInstance[pid] ?: return null
        return spoofedLocations[instanceId]
    }

    /**
     * Get the clipboard store for an instance.
     */
    internal fun getClipForInstance(instanceId: String): Any? = clipboardStore[instanceId]

    /**
     * Set the clipboard for an instance.
     */
    internal fun setClipForInstance(instanceId: String, clip: Any?) {
        clipboardStore[instanceId] = clip
    }

    /**
     * Rewrite a package name in method arguments.
     * If the package is one of our virtual packages, replace it with the host package.
     */
    internal fun rewritePackageName(packageName: String?): String {
        if (packageName == null) return VirtualConstants.HOST_PACKAGE
        return if (virtualPackages.contains(packageName)) {
            VirtualConstants.HOST_PACKAGE
        } else {
            packageName
        }
    }

// ========================================================================
// InvocationHandler implementations for each service proxy
// ========================================================================

/**
 * Notification Manager Proxy — intercepts notification-related IPC.
 *
 * Key methods:
 * - enqueueNotificationWithTag: Rewrite package name so system accepts it
 * - cancelNotificationWithTag: Route to correct virtual notification
 * - areNotificationsEnabled: Return true for virtual apps
 * - createNotificationChannel: Prefix channel ID with instanceId
 * - getNotificationChannels: Filter to virtual app's channels
 */
internal class NotificationManagerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "NMProxy"
    }

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        val callingPid = android.os.Process.myPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)

        return try {
            when (method.name) {
                "enqueueNotificationWithTag" -> handleEnqueueNotification(method, args, isVirtual)
                "cancelNotificationWithTag" -> handleCancelNotification(method, args, isVirtual)
                "areNotificationsEnabled" -> handleAreNotificationsEnabled(method, args, isVirtual)
                "areNotificationsEnabledForPackage" -> handleAreNotificationsEnabled(method, args, isVirtual)
                "createNotificationChannels" -> handleCreateNotificationChannels(method, args, isVirtual)
                "createNotificationChannelGroups" -> invokeOriginalSafe(method, args)
                "getNotificationChannels",
                "getNotificationChannelsForPackage" -> handleGetNotificationChannels(method, args, isVirtual)
                "getActiveNotifications" -> handleGetActiveNotifications(method, args, isVirtual)
                "cancelAllNotifications" -> handleCancelAllNotifications(method, args, isVirtual)
                else -> invokeOriginalSafe(method, args)
            }
        } catch (e: Exception) {
            val cause = if (e is java.lang.reflect.InvocationTargetException) e.cause else e
            if (cause is SecurityException) {
                Timber.tag(TAG).d("SecurityException suppressed in ${method.name}: ${cause.message}")
                getDefaultReturnValue(method)
            } else {
                Timber.tag(TAG).e(e, "Error in ${method.name}")
                invokeOriginalSafe(method, args)
            }
        }
    }

    /**
     * Check if any String argument is a known virtual package.
     * Invoke original method, rewriting virtual package args to host package first.
     * Prevents SecurityExceptions from package/UID mismatch.
     */
    private fun invokeOriginalSafe(method: Method, args: Array<out Any>?): Any? {
        if (args == null) return method.invoke(original)
        val newArgs = args.toMutableList().toTypedArray()
        for (i in newArgs.indices) {
            if (newArgs[i] is String && manager.isVirtualPackage(newArgs[i] as String)) {
                newArgs[i] = VirtualConstants.HOST_PACKAGE
            }
        }
        return method.invoke(original, *newArgs)
    }

    private fun getDefaultReturnValue(method: Method): Any? {
        return when (method.returnType) {
            Boolean::class.java, java.lang.Boolean::class.java -> true
            Int::class.java, java.lang.Integer::class.java -> 0
            else -> null
        }
    }

    private fun handleEnqueueNotification(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalSafe(method, args)

        // 三级策略（应用单独 > 配置组 > 全局）：block = 本地答 true，不转发。
        // 见 docs/设计/设计-系统服务代理的欺骗策略.md §1
        val guestPackageName = (args.getOrNull(0) as? String)
        if (guestPackageName != null && !com.nextvm.core.model.NotifPolicy.shouldForward(guestPackageName)) {
            val (mode, source) = com.nextvm.core.model.NotifPolicy.modeWithSource(guestPackageName)
            Timber.tag(TAG).d("Notification blocked for $guestPackageName (mode=$mode source=$source)")
            return true
        }

        // enqueueNotificationWithTag(String pkg, String opPkg, String tag, int id, Notification n, int userId)
        // Rewrite pkg (arg[0]) and opPkg (arg[1]) to host package
        val newArgs = args.toMutableList().toTypedArray()
        if (args.isNotEmpty() && args[0] is String) {
            val virtualPkg = args[0] as String
            if (manager.isVirtualPackage(virtualPkg)) {
                newArgs[0] = VirtualConstants.HOST_PACKAGE
                Timber.tag(TAG).d("Rewrote notification pkg: $virtualPkg -> ${VirtualConstants.HOST_PACKAGE}")
            }
        }
        if (args.size > 1 && args[1] is String) {
            val opPkg = args[1] as String
            if (manager.isVirtualPackage(opPkg)) {
                newArgs[1] = VirtualConstants.HOST_PACKAGE
            }
        }
        // Prefix the tag with the virtual package for isolation
        if (args.size > 2 && args[2] is String?) {
            val originalTag = args[2] as? String ?: ""
            val instanceId = manager.currentGuestPackage()
            newArgs[2] = "${instanceId ?: "v"}_$originalTag"
        }
        // **channelId 必须跟着一起加前缀**：`handleCreateNotificationChannels` 已经把渠道
        // 建成了 `<instanceId>_<原id>`，而 Notification 对象内部仍指向原始 id。
        // 两边不一致时 NotificationManagerService 找不到渠道 → checkDisqualifyingFeatures
        // **静默丢弃**（不抛异常，所以 NMProxy 看不到 SecurityException，dumpsys 里也没有）。
        // 实测：pkg 已改写成宿主、渠道已建成，但 dumpsys 仍 0 条，根因就是这里。
        if (args.size > 4 && args[4] is android.app.Notification) {
            val n = args[4] as android.app.Notification
            runCatching {
                val f = android.app.Notification::class.java.getDeclaredField("mChannelId")
                f.isAccessible = true
                val old = f.get(n) as? String
                if (!old.isNullOrEmpty()) {
                    val instanceId = manager.currentGuestPackage()
                    val prefixed = "${instanceId ?: "v"}_$old"
                    f.set(n, prefixed)
                    Timber.tag(TAG).d("Prefixed notification channelId: $old -> $prefixed")
                }
            }.onFailure {
                Timber.tag(TAG).d("channelId rewrite failed: ${it.javaClass.simpleName}")
            }
        }
        // PendingIntent 无害空值：通知的 pkg 已改成宿主，但 Notification 内部的
        // contentIntent/deleteIntent/fullScreenIntent 仍指向 guest 的组件 ——
        // NotificationManagerService 会校验「通知包 == PendingIntent 创建者包」，
        // 不一致又是一次"半吊子"（同 Shortcut）。当前阶段按用户决策**置空**：
        // 通知照常显示，只是点击不响应（比崩掉好）。要做"点击能打开"需重包 PendingIntent，
        // 见 docs/设计/设计-系统服务代理的欺骗策略.md §1.6。
        if (args.size > 4 && args[4] is android.app.Notification) {
            try {
                val n = args[4] as android.app.Notification
                clearPendingIntents(n)
            } catch (t: Throwable) {
                Timber.tag(TAG).d("clearPendingIntents failed: ${t.javaClass.simpleName}")
            }
        }

        return method.invoke(original, *newArgs)
    }

    /** 把 Notification 的三个 PendingIntent 字段置空（无害但会失去点击响应）。 */
    private fun clearPendingIntents(n: android.app.Notification) {
        var cleared = 0
        for (name in arrayOf("contentIntent", "deleteIntent", "fullScreenIntent")) {
            val f = runCatching { android.app.Notification::class.java.getField(name) }.getOrNull()
                ?: runCatching {
                    android.app.Notification::class.java.getDeclaredField(name)
                        .also { it.isAccessible = true }
                }.getOrNull()
                ?: continue
            if (f.get(n) != null) {
                f.set(n, null)
                cleared++
            }
        }
        if (cleared > 0) {
            Timber.tag(TAG).d("Cleared $cleared PendingIntent(s) from guest notification")
        }
    }

    private fun handleCancelNotification(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalSafe(method, args)

        val newArgs = args.toMutableList().toTypedArray()
        // Rewrite package name
        if (args.isNotEmpty() && args[0] is String) {
            val packageName = args[0] as String
            if (manager.isVirtualPackage(packageName)) {
                newArgs[0] = VirtualConstants.HOST_PACKAGE
            }
        }
        // Prefix tag
        if (args.size > 1 && args[1] is String?) {
            val tag = args[1] as? String ?: ""
            val instanceId = manager.currentGuestPackage()
            newArgs[1] = "${instanceId ?: "v"}_$tag"
        }

        return method.invoke(original, *newArgs)
    }

    private fun handleAreNotificationsEnabled(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalSafe(method, args)
        // Always report notifications as enabled for virtual apps
        return true
    }

    private fun handleCreateNotificationChannels(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalSafe(method, args)

        val newArgs = args.toMutableList().toTypedArray()
        val instanceId = manager.currentGuestPackage()

        // Rewrite package name in first arg
        if (args.isNotEmpty() && args[0] is String) {
            val packageName = args[0] as String
            if (manager.isVirtualPackage(packageName)) {
                newArgs[0] = VirtualConstants.HOST_PACKAGE
            }
        }

        // Prefix channel IDs with instanceId to isolate between clones
        if (instanceId != null && args.size > 1) {
            try {
                val parceledListSlice = args[1]
                val getListMethod = parceledListSlice::class.java.getMethod("getList")
                val channels = getListMethod.invoke(parceledListSlice) as? List<*>
                channels?.forEach { channel ->
                    if (channel != null) {
                        try {
                            val idField = findField(channel::class.java, "mId")
                                ?: channel::class.java.getDeclaredField("mId")
                            idField.isAccessible = true
                            val originalId = idField.get(channel) as? String ?: return@forEach
                            if (!originalId.startsWith("${instanceId}_")) {
                                idField.set(channel, "${instanceId}_${originalId}")
                                Timber.tag(TAG).d("Prefixed channel ID: $originalId -> ${instanceId}_$originalId")
                            }
                        } catch (_: Exception) { /* Channel ID field not accessible */ }
                    }
                }
            } catch (e: Exception) {
                Timber.tag(TAG).w("Failed to prefix notification channel IDs: ${e.message}")
            }
        }

        return method.invoke(original, *newArgs)
    }

    private fun handleGetNotificationChannels(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalSafe(method, args)

        val newArgs = args.toMutableList().toTypedArray()
        if (args.isNotEmpty() && args[0] is String) {
            val packageName = args[0] as String
            if (manager.isVirtualPackage(packageName)) {
                newArgs[0] = VirtualConstants.HOST_PACKAGE
            }
        }

        return method.invoke(original, *newArgs)
    }

    private fun handleGetActiveNotifications(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalSafe(method, args)

        val newArgs = if (args != null) {
            val mutArgs = args.toMutableList().toTypedArray()
            if (mutArgs.isNotEmpty() && mutArgs[0] is String) {
                val pkg = mutArgs[0] as String
                if (manager.isVirtualPackage(pkg)) {
                    mutArgs[0] = VirtualConstants.HOST_PACKAGE
                }
            }
            mutArgs
        } else args

        return method.invoke(original, *(newArgs ?: emptyArray()))
    }

    private fun handleCancelAllNotifications(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalSafe(method, args)

        val newArgs = args.toMutableList().toTypedArray()
        if (args.isNotEmpty() && args[0] is String) {
            val packageName = args[0] as String
            if (manager.isVirtualPackage(packageName)) {
                newArgs[0] = VirtualConstants.HOST_PACKAGE
            }
        }
        return try {
            method.invoke(original, *newArgs)
        } catch (e: java.lang.reflect.InvocationTargetException) {
            if (e.cause is SecurityException) {
                // NEXTVM's UID doesn't own the guest package — swallow silently.
                Timber.tag(TAG).d("cancelAllNotifications SecurityException suppressed: ${e.cause?.message}")
                null
            } else throw e
        }
    }

}

/**
 * Location Manager Proxy — intercepts location service calls.
 *
 * Key methods:
 * - getLastLocation: Return spoofed GPS if configured
 * - requestLocationUpdates: Provide mock locations
 * - getProviders: Return available providers
 * - isProviderEnabled: Report GPS/network enabled status
 */
internal class LocationManagerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "LocProxy"
    }

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        val callingPid = android.os.Process.myPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)

        return try {
            when (method.name) {
                "getLastLocation" -> handleGetLastLocation(method, args, isVirtual)
                "getLastKnownLocation" -> handleGetLastLocation(method, args, isVirtual)
                "requestLocationUpdates" -> handleRequestLocationUpdates(method, args, isVirtual)
                "removeUpdates" -> invokeOriginalOf(original, method, args)
                "getProviders" -> handleGetProviders(method, args, isVirtual)
                "getAllProviders" -> handleGetProviders(method, args, isVirtual)
                "isProviderEnabled",
                "isProviderEnabledForUser" -> handleIsProviderEnabled(method, args, isVirtual)
                "getBestProvider" -> handleGetBestProvider(method, args, isVirtual)
                "getGnssYearOfHardware" -> if (isVirtual) 2024 else invokeOriginalOf(original, method, args)
                else -> invokeOriginalOf(original, method, args)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error in ${method.name}")
            try { invokeOriginalOf(original, method, args) } catch (_: Exception) { null }
        }
    }

    private fun handleGetLastLocation(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val spoofedLoc = manager.getSpoofedLocationForPid(android.os.Process.myPid())
        if (spoofedLoc != null) {
            val location = createMockLocation(spoofedLoc.first, spoofedLoc.second)
            Timber.tag(TAG).d("Returning spoofed location: ${spoofedLoc.first}, ${spoofedLoc.second}")
            return location
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleRequestLocationUpdates(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        // If we have spoofed location, intercept and provide mock updates
        val spoofedLoc = manager.getSpoofedLocationForPid(android.os.Process.myPid())
        if (spoofedLoc != null) {
            Timber.tag(TAG).d("Intercepting location updates for virtual app (spoofed GPS active)")
            // Still register with real system to avoid ANR, but listener will get our mock data
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleGetProviders(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        // Return standard providers
        return listOf("gps", "network", "passive")
    }

    private fun handleIsProviderEnabled(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        // Report all providers enabled for virtual apps
        return true
    }

    private fun handleGetBestProvider(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        return "gps"
    }

    private fun createMockLocation(lat: Double, lng: Double): Any {
        val locationClass = Class.forName("android.location.Location")
        val location = locationClass.getConstructor(String::class.java).newInstance("gps")

        locationClass.getDeclaredMethod("setLatitude", Double::class.javaPrimitiveType).invoke(location, lat)
        locationClass.getDeclaredMethod("setLongitude", Double::class.javaPrimitiveType).invoke(location, lng)
        locationClass.getDeclaredMethod("setAccuracy", Float::class.javaPrimitiveType).invoke(location, 3.0f)
        locationClass.getDeclaredMethod("setTime", Long::class.javaPrimitiveType).invoke(location, System.currentTimeMillis())

        try {
            locationClass.getDeclaredMethod("setElapsedRealtimeNanos", Long::class.javaPrimitiveType)
                .invoke(location, android.os.SystemClock.elapsedRealtimeNanos())
        } catch (_: Exception) { /* OK on older APIs */ }

        locationClass.getDeclaredMethod("setAltitude", Double::class.javaPrimitiveType).invoke(location, 0.0)
        locationClass.getDeclaredMethod("setBearing", Float::class.javaPrimitiveType).invoke(location, 0.0f)
        locationClass.getDeclaredMethod("setSpeed", Float::class.javaPrimitiveType).invoke(location, 0.0f)

        return location
    }

}

/**
 * Telephony Manager Proxy — intercepts telephony identity and status calls.
 *
 * Key methods:
 * - getDeviceId/getImei: Return spoofed IMEI
 * - getSubscriberId: Return spoofed IMSI
 * - getLine1Number: Return spoofed phone number
 * - getSimOperatorName/getNetworkOperatorName: Return spoofed carrier
 * - getSimState: Report ready
 */
internal class TelephonyManagerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "TelProxy"
    }

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        // SvcTrace (v31): record-only wrapper; see svcTrace above.
        val callingPid = android.os.Process.myPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)
        if (isVirtual) svcTrace("telephony", method.name, true, null, args, null, -1, null)
        val result = invokeDispatch(proxy, method, args, isVirtual)
        if (isVirtual) svcTrace("telephony", method.name, true, null, args, result, 0, null)
        return result
    }

    private fun invokeDispatch(proxy: Any, method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (isVirtual) {
            val api = DeviceIdentifierApi.fromMethodName(method.name)
            if (api != null) {
                val outcome = DeviceIdentifierPolicy.decide(
                    api,
                    android.os.Build.VERSION.SDK_INT,
                    DeviceIdentifierPolicy.MODE_NULL,
                    android.os.Process.myUid()
                )
                when (outcome) {
                    is IdentifierOutcome.Throws -> {
                        svcTrace("telephony", method.name, true, "policy=" + outcome.type, args, null, -1, null)
                        throw SecurityException(outcome.message)
                    }
                    is IdentifierOutcome.Value -> {
                        svcTrace("telephony", method.name, true, "policy=value", args, outcome.value, 0, null)
                        return outcome.value
                    }
                    else -> {
                        // PassThrough：走原有 handler 分支
                    }
                }
            }
        }
        return try {
            when (method.name) {
                "getDeviceId",
                "getDeviceIdForPhone" -> handleGetDeviceId(method, args, isVirtual)
                "getImeiForSlot",
                "getImei" -> handleGetImei(method, args, isVirtual)
                "getSubscriberId",
                "getSubscriberIdForSubscriber" -> handleGetSubscriberId(method, args, isVirtual)
                "getLine1Number",
                "getLine1NumberForDisplay" -> handleGetLineNumber(method, args, isVirtual)
                "getSimOperatorName",
                "getSimOperatorNameForPhone" -> handleGetSimOperator(method, args, isVirtual)
                "getNetworkOperatorName",
                "getNetworkOperatorNameForPhone" -> handleGetNetworkOperator(method, args, isVirtual)
                "getSimSerialNumber" -> handleGetSimSerial(method, args, isVirtual)
                "getSimState",
                "getSimStateForSlotIndex" -> handleGetSimState(method, args, isVirtual)
                "getMeid",
                "getMeidForSlot" -> handleGetMeid(method, args, isVirtual)
                "getNetworkType",
                "getDataNetworkType",
                "getDataNetworkTypeForSubscriber",
                "getNetworkTypeForSubscriber" -> handleGetNetworkType(method, args, isVirtual)
                "getPhoneType" -> if (isVirtual) 1 /* GSM */ else invokeOriginalOf(original, method, args)
                else -> invokeOriginalOf(original, method, args)
            }
        } catch (e: SecurityException) {
            // UID/package security mismatch — return safe defaults for virtual calls
            Timber.tag(TAG).w(e, "SecurityException in ${method.name}: ${e.message}")
            getDefaultForMethod(method.name)
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error in ${method.name}")
            getDefaultForMethod(method.name)
        }
    }

    private fun getDefaultForMethod(methodName: String): Any? {
        return when {
            methodName.contains("NetworkType", ignoreCase = true) -> 13 // LTE
            methodName.contains("SimState", ignoreCase = true) -> 5 // SIM_STATE_READY
            methodName.contains("PhoneType", ignoreCase = true) -> 1 // GSM
            else -> null
        }
    }

    private fun handleGetDeviceId(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(android.os.Process.myPid())
        return profile?.imei?.ifEmpty { generateFakeImei() } ?: invokeOriginalOf(original, method, args)
    }

    private fun handleGetImei(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(android.os.Process.myPid())
        return profile?.imei?.ifEmpty { generateFakeImei() } ?: invokeOriginalOf(original, method, args)
    }

    private fun handleGetSubscriberId(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(android.os.Process.myPid())
        val mcc = profile?.mcc ?: "310"
        val mnc = profile?.mnc ?: "260"
        return "${mcc}${mnc}${generateConsistentDigits(profile?.serial ?: "default", 10)}"
    }

    private fun handleGetLineNumber(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(android.os.Process.myPid())
        return if (profile?.carrierName?.isNotEmpty() == true) {
            "+1${generateConsistentDigits(profile.serial, 10)}"
        } else {
            ""
        }
    }

    private fun handleGetSimOperator(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(android.os.Process.myPid())
        return profile?.carrierName?.ifEmpty { null } ?: invokeOriginalOf(original, method, args)
    }

    private fun handleGetNetworkOperator(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(android.os.Process.myPid())
        return profile?.carrierName?.ifEmpty { null } ?: invokeOriginalOf(original, method, args)
    }

    private fun handleGetSimSerial(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(android.os.Process.myPid())
        return generateConsistentDigits(profile?.serial ?: "simserial", 20)
    }

    private fun handleGetSimState(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        // SIM_STATE_READY = 5
        return 5
    }

    private fun handleGetMeid(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        val profile = manager.getDeviceProfileForPid(android.os.Process.myPid())
        return profile?.let { generateConsistentDigits(it.serial.ifEmpty { "meid" }, 14) }
            ?: invokeOriginalOf(original, method, args)
    }

    private fun handleGetNetworkType(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        return invokeOriginalOf(original, method, args)
    }

    private fun generateFakeImei(): String {
        // Deterministic 15-digit IMEI with valid Luhn check
        val base = "35${generateConsistentDigits("imei_default", 12)}"
        return base.take(14) + luhnCheckDigit(base.take(14))
    }

    private fun generateConsistentDigits(seed: String, length: Int): String {
        val hash = seed.hashCode().toLong().let { if (it < 0) -it else it }
        val sb = StringBuilder()
        var value = hash
        for (i in 0 until length) {
            sb.append((value % 10).toInt())
            value = value / 10 + hash * (i + 1)
            if (value < 0) value = -value
        }
        return sb.toString().take(length)
    }

    private fun luhnCheckDigit(number: String): Char {
        var sum = 0
        var alternate = true
        for (i in number.length - 1 downTo 0) {
            var n = number[i] - '0'
            if (alternate) {
                n *= 2
                if (n > 9) n -= 9
            }
            sum += n
            alternate = !alternate
        }
        return ((10 - (sum % 10)) % 10 + '0'.code).toChar()
    }

}

/**
 * Connectivity Manager Proxy — intercepts network connectivity queries.
 *
 * Key methods:
 * - getActiveNetworkInfo: Filter based on network policy
 * - getNetworkCapabilities: Report based on policy
 * - registerNetworkCallback: Intercept for per-app control
 */
internal class ConnectivityManagerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "ConnProxy"
    }

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        // SvcTrace (v31): record-only wrapper; the instance's network
        // policy rides along because an OFFLINE misjudgment makes the
        // dispatched handlers below return null / swallow callbacks —
        // a prime suspect for the guest's never-satisfied init gate.
        val callingPid = android.os.Process.myPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)
        val policy = if (isVirtual) {
            manager.getNetworkPolicyForPid(callingPid)?.toString()
        } else {
            null
        }
        if (isVirtual) svcTrace("connectivity", method.name, true, policy, args, null, -1, null)
        val result = invokeDispatch(proxy, method, args, isVirtual)
        if (isVirtual) svcTrace("connectivity", method.name, true, policy, args, result, 0, null)
        return result
    }

    private fun invokeDispatch(proxy: Any, method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        return try {
            when (method.name) {
                "getActiveNetworkInfo" -> handleGetActiveNetworkInfo(method, args, isVirtual)
                "getActiveNetwork" -> handleGetActiveNetwork(method, args, isVirtual)
                "getNetworkCapabilities" -> handleGetNetworkCapabilities(method, args, isVirtual)
                "getAllNetworkInfo" -> handleGetAllNetworkInfo(method, args, isVirtual)
                "isActiveNetworkMetered" -> handleIsMetered(method, args, isVirtual)
                "registerNetworkCallback" -> handleRegisterCallback(method, args, isVirtual)
                "unregisterNetworkCallback" -> invokeOriginalOf(original, method, args)
                "getNetworkInfo" -> handleGetNetworkInfo(method, args, isVirtual)
                else -> invokeOriginalOf(original, method, args)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error in ${method.name}")
            try { invokeOriginalOf(original, method, args) } catch (_: Exception) { null }
        }
    }

    private fun handleGetActiveNetworkInfo(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val policy = manager.getNetworkPolicyForPid(android.os.Process.myPid())
        if (policy == NetworkPolicy.OFFLINE) {
            Timber.tag(TAG).d("Returning null NetworkInfo for OFFLINE virtual app")
            return null
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleGetActiveNetwork(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val policy = manager.getNetworkPolicyForPid(android.os.Process.myPid())
        if (policy == NetworkPolicy.OFFLINE) {
            return null
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleGetNetworkCapabilities(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val policy = manager.getNetworkPolicyForPid(android.os.Process.myPid())
        if (policy == NetworkPolicy.OFFLINE) {
            return null
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleGetAllNetworkInfo(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val policy = manager.getNetworkPolicyForPid(android.os.Process.myPid())
        if (policy == NetworkPolicy.OFFLINE) {
            return emptyArray<Any>()
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleIsMetered(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        return invokeOriginalOf(original, method, args)
    }

    private fun handleRegisterCallback(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val policy = manager.getNetworkPolicyForPid(android.os.Process.myPid())
        if (policy == NetworkPolicy.OFFLINE) {
            Timber.tag(TAG).d("Blocking network callback registration for OFFLINE app")
            return null
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleGetNetworkInfo(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val policy = manager.getNetworkPolicyForPid(android.os.Process.myPid())
        if (policy == NetworkPolicy.OFFLINE) {
            return null
        }

        return invokeOriginalOf(original, method, args)
    }

}

/**
 * Alarm Manager Proxy — isolates alarms per virtual app.
 *
 * Key methods:
 * - set/setExact/setRepeating: Tag with instanceId for routing
 * - cancel: Cancel only this instance's alarms
 */
internal class AlarmManagerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "AlarmProxy"
    }

    // Track alarms per instance: instanceId -> list of PendingIntent hashcodes
    private val trackedAlarms = mutableMapOf<String, MutableSet<Int>>()

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        val callingPid = android.os.Process.myPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)

        return try {
            when (method.name) {
                "set" -> handleSetAlarm(method, args, isVirtual)
                "setExact" -> handleSetAlarm(method, args, isVirtual)
                "setRepeating" -> handleSetAlarm(method, args, isVirtual)
                "setWindow" -> handleSetAlarm(method, args, isVirtual)
                "setInexactRepeating" -> handleSetAlarm(method, args, isVirtual)
                "setAndAllowWhileIdle" -> handleSetAlarm(method, args, isVirtual)
                "setExactAndAllowWhileIdle" -> handleSetAlarm(method, args, isVirtual)
                "cancel" -> handleCancelAlarm(method, args, isVirtual)
                "getNextAlarmClock" -> handleGetNextAlarm(method, args, isVirtual)
                else -> invokeOriginalOf(original, method, args)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error in ${method.name}")
            try { invokeOriginalOf(original, method, args) } catch (_: Exception) { null }
        }
    }

    private fun handleSetAlarm(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null) {
            // Track the PendingIntent for later cancellation
            val piArg = args.lastOrNull()
            if (piArg != null) {
                trackedAlarms.getOrPut(instanceId) { mutableSetOf() }.add(System.identityHashCode(piArg))
            }
            Timber.tag(TAG).d("Virtual alarm set for instance: $instanceId")
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleCancelAlarm(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null) {
            val piArg = args.firstOrNull()
            if (piArg != null) {
                trackedAlarms[instanceId]?.remove(System.identityHashCode(piArg))
            }
            Timber.tag(TAG).d("Virtual alarm cancelled for instance: $instanceId")
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleGetNextAlarm(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        return invokeOriginalOf(original, method, args)
    }

    /**
     * Cancel all alarms for a specific instance (called on app uninstall/stop).
     */
    fun cancelAllAlarmsForInstance(instanceId: String) {
        trackedAlarms.remove(instanceId)
        Timber.tag(TAG).d("All alarms cancelled for instance: $instanceId")
    }

}

/**
 * Clipboard Manager Proxy — isolates clipboard per virtual app.
 *
 * Key methods:
 * - setPrimaryClip: Store in per-instance clipboard
 * - getPrimaryClip: Return from per-instance clipboard
 * - hasPrimaryClip: Check per-instance clipboard
 */
internal class ClipboardManagerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "ClipProxy"
    }

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        val callingPid = android.os.Process.myPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)

        return try {
            when (method.name) {
                "setPrimaryClip" -> handleSetPrimaryClip(method, args, isVirtual)
                "getPrimaryClip" -> handleGetPrimaryClip(method, args, isVirtual)
                "hasPrimaryClip" -> handleHasPrimaryClip(method, args, isVirtual)
                "getPrimaryClipDescription" -> handleGetPrimaryClipDescription(method, args, isVirtual)
                "addPrimaryClipChangedListener" -> invokeOriginalOf(original, method, args)
                "removePrimaryClipChangedListener" -> invokeOriginalOf(original, method, args)
                "hasClipboardText" -> handleHasClipboardText(method, args, isVirtual)
                else -> invokeOriginalOf(original, method, args)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error in ${method.name}")
            try { invokeOriginalOf(original, method, args) } catch (_: Exception) { null }
        }
    }

    private fun handleSetPrimaryClip(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null) {
            // Store clip data in isolated per-instance storage
            val clipData = args.firstOrNull()
            manager.setClipForInstance(instanceId, clipData)
            Timber.tag(TAG).d("Clipboard set for instance: $instanceId (isolated)")
            // Also set on real clipboard for cross-app paste support
            return invokeOriginalOf(original, method, args)
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleGetPrimaryClip(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null) {
            val clip = manager.getClipForInstance(instanceId)
            if (clip != null) {
                Timber.tag(TAG).d("Returning isolated clipboard for instance: $instanceId")
                return clip
            }
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleHasPrimaryClip(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null) {
            return manager.getClipForInstance(instanceId) != null
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleGetPrimaryClipDescription(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null) {
            val clip = manager.getClipForInstance(instanceId)
            if (clip != null) {
                try {
                    val getDescMethod = clip::class.java.getDeclaredMethod("getDescription")
                    return getDescMethod.invoke(clip)
                } catch (_: Exception) { /* fall through */ }
            }
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleHasClipboardText(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null) {
            val clip = manager.getClipForInstance(instanceId) ?: return false
            try {
                val getItemCount = clip::class.java.getDeclaredMethod("getItemCount")
                val count = getItemCount.invoke(clip) as Int
                return count > 0
            } catch (_: Exception) { /* fall through */ }
        }

        return invokeOriginalOf(original, method, args)
    }

}

/**
 * Account Manager Proxy — filters/spoofs accounts for virtual apps.
 *
 * Key methods:
 * - getAccounts/getAccountsByType: Filter to virtual app's accounts only
 */
internal class AccountManagerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "AcctProxy"
    }

    // Per-instance account lists
    private val virtualAccounts = mutableMapOf<String, MutableList<Any>>()

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        val callingPid = android.os.Process.myPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)

        return try {
            when (method.name) {
                "getAccounts" -> handleGetAccounts(method, args, isVirtual)
                "getAccountsForPackage" -> handleGetAccounts(method, args, isVirtual)
                "getAccountsByType",
                "getAccountsByTypeForPackage" -> handleGetAccountsByType(method, args, isVirtual)
                "addAccountExplicitly" -> handleAddAccount(method, args, isVirtual)
                "removeAccount",
                "removeAccountAsUser" -> handleRemoveAccount(method, args, isVirtual)
                "getAuthToken",
                "getAuthTokenLabel" -> invokeOriginalOf(original, method, args)
                "hasFeatures" -> invokeOriginalOf(original, method, args)
                else -> invokeOriginalOf(original, method, args)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error in ${method.name}")
            try { invokeOriginalOf(original, method, args) } catch (_: Exception) { null }
        }
    }

    private fun handleGetAccounts(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null) {
            val accounts = virtualAccounts[instanceId]
            if (accounts != null) {
                try {
                    val accountClass = Class.forName("android.accounts.Account")
                    val arr = java.lang.reflect.Array.newInstance(accountClass, accounts.size)
                    accounts.forEachIndexed { i, acct ->
                        java.lang.reflect.Array.set(arr, i, acct)
                    }
                    return arr
                } catch (_: Exception) { /* fall through */ }
            }
            // Return empty account array
            try {
                val accountClass = Class.forName("android.accounts.Account")
                return java.lang.reflect.Array.newInstance(accountClass, 0)
            } catch (_: Exception) { /* fall through */ }
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleGetAccountsByType(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val accountType = args?.firstOrNull() as? String
        val instanceId = manager.currentGuestPackage()

        if (accountType == "com.google" && instanceId != null) {
            // ---- ACCOUNT ISOLATION ----
            // Ask the GMS router for this instance's virtual account.
            // - Non-null result  → return ONLY this instance's account (full isolation)
            // - null result      → instance hasn't signed in yet, fall back to host accounts
            //                      so the user can complete the sign-in flow
            val router = manager.gmsRouter
            if (router != null) {
                val virtualAccounts = router.getVirtualGoogleAccounts(instanceId)
                if (virtualAccounts != null) {
                    // Instance is signed in — return isolated account only
                    Timber.tag(TAG).d("Account isolation: returning ${virtualAccounts.size} " +
                            "virtual account(s) for $instanceId (hiding host accounts)")
                    return virtualAccounts.toTypedArray()
                }
                // null = not yet signed in → allow host accounts for sign-in flow (fall through)
                Timber.tag(TAG).d("Account isolation: instance $instanceId not signed in — " +
                        "allowing host accounts for initial sign-in")
            }

            // Fallback: return real host Google accounts (for initial sign-in)
            try {
                val context = manager.getAppContext()
                if (context != null) {
                    val accountManager = android.accounts.AccountManager.get(context)
                    val hostGoogleAccounts = accountManager.getAccountsByType("com.google")
                    if (hostGoogleAccounts.isNotEmpty()) {
                        Timber.tag(TAG).d("Returning ${hostGoogleAccounts.size} host accounts for sign-in flow ($instanceId)")
                        return hostGoogleAccounts
                    }
                }
            } catch (e: Exception) {
                Timber.tag(TAG).w("Failed to get host Google accounts: ${e.message}")
            }
        }

        // For non-Google types or if host accounts unavailable, return virtual accounts
        return handleGetAccounts(method, args, true)
    }

    private fun handleAddAccount(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null && args.isNotEmpty()) {
            virtualAccounts.getOrPut(instanceId) { mutableListOf() }.add(args[0])
            Timber.tag(TAG).d("Added virtual account for instance: $instanceId")
            return true
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleRemoveAccount(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null && args.isNotEmpty()) {
            virtualAccounts[instanceId]?.remove(args[0])
            Timber.tag(TAG).d("Removed virtual account for instance: $instanceId")
        }

        return invokeOriginalOf(original, method, args)
    }

}

/**
 * Window Manager Proxy — intercepts window management for overlay/toast control.
 */
internal class WindowManagerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "WinProxy"
    }

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        val callingPid = android.os.Process.myPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)

        return try {
            val result = when (method.name) {
                "addView" -> handleAddView(method, args, isVirtual)
                "removeView" -> invokeOriginalOf(original, method, args)
                "updateViewLayout" -> invokeOriginalOf(original, method, args)
                "openSession" -> invokeOriginalOf(original, method, args)
                "getInitialDisplaySize" -> invokeOriginalOf(original, method, args)
                "hasNavigationBar" -> invokeOriginalOf(original, method, args)
                else -> invokeOriginalOf(original, method, args)
            }
            // 2026-12-15：窗口服务代理返回值日志（只用 Timber = debug 才落 debug-trace；
            // 用于对照 deepseek 启动时的窗口返回值，release 下 isDebugBuild 短路）。
            if (com.nextvm.core.common.DebugFlags.isDebugBuild()) {
                Timber.tag(TAG).d(
                    "wm %s virtual=%s -> %s",
                    method.name, isVirtual, briefWindowResult(result)
                )
            }
            result
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error in ${method.name}")
            try { invokeOriginalOf(original, method, args) } catch (_: Exception) { null }
        }
    }

    /** 把返回值压成单行摘要（null / 点对象取尺寸 / 其它用类名，避免字符串过长与副作用） */
    private fun briefWindowResult(r: Any?): String = when (r) {
        null -> "null"
        is android.graphics.Point -> "Point(${r.x},${r.y})"
        is android.graphics.Rect -> "Rect(${r.left},${r.top},${r.right},${r.bottom})"
        is android.view.WindowManager.LayoutParams -> "LP(type=${r.type},w=${r.width},h=${r.height})"
        is Boolean, is Number, is String -> r.toString()
        else -> r.javaClass.simpleName
    }

    private fun handleAddView(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalOf(original, method, args)
        Timber.tag(TAG).d("Virtual app adding window view")
        return invokeOriginalOf(original, method, args)
    }

}

/**
 * Audio Manager Proxy — intercepts audio focus and volume controls.
 */
internal class AudioManagerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "AudioProxy"
    }

    // Track audio focus per instance
    private val audioFocusHolders = mutableMapOf<String, Any?>()

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        val callingPid = android.os.Process.myPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)

        return try {
            when (method.name) {
                "requestAudioFocus" -> handleRequestAudioFocus(method, args, isVirtual)
                "abandonAudioFocus" -> handleAbandonAudioFocus(method, args, isVirtual)
                "adjustVolume",
                "adjustStreamVolume",
                "adjustSuggestedStreamVolume" -> handleAdjustVolume(method, args, isVirtual)
                "setStreamVolume" -> handleSetStreamVolume(method, args, isVirtual)
                "getStreamVolume",
                "getStreamMaxVolume" -> invokeOriginalOf(original, method, args)
                "setRingerMode",
                "getRingerMode" -> invokeOriginalOf(original, method, args)
                "isMusicActive" -> invokeOriginalOf(original, method, args)
                else -> invokeOriginalOf(original, method, args)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error in ${method.name}")
            try { invokeOriginalOf(original, method, args) } catch (_: Exception) { null }
        }
    }

    private fun handleRequestAudioFocus(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null && args != null) {
            audioFocusHolders[instanceId] = args.firstOrNull()
            Timber.tag(TAG).d("Audio focus requested by instance: $instanceId")
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleAbandonAudioFocus(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null) {
            audioFocusHolders.remove(instanceId)
            Timber.tag(TAG).d("Audio focus abandoned by instance: $instanceId")
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleAdjustVolume(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        Timber.tag(TAG).d("Virtual app adjusting volume")
        return invokeOriginalOf(original, method, args)
    }

    private fun handleSetStreamVolume(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        Timber.tag(TAG).d("Virtual app setting stream volume")
        return invokeOriginalOf(original, method, args)
    }

}

/**
 * Job Scheduler Proxy — isolates scheduled jobs per virtual app.
 *
 * Key methods:
 * - schedule: Tag with instanceId
 * - cancel/cancelAll: Route to instance-specific jobs
 * - getAllPendingJobs: Return only this instance's jobs
 */
internal class JobSchedulerProxyHandler(
    private val original: Any,
    private val manager: SystemServiceProxyManager
) : InvocationHandler {

    companion object {
        private const val TAG = "JobProxy"
    }

    // Track jobs per instance: instanceId -> set of jobIds
    private val trackedJobs = mutableMapOf<String, MutableSet<Int>>()
    // Original job component mappings: jobId -> original ComponentName
    private val jobComponentMappings = mutableMapOf<Int, android.content.ComponentName>()

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        val callingPid = android.os.Process.myPid()
        val isVirtual = manager.isVirtualCallOrArgs(callingPid, args)

        return try {
            when (method.name) {
                "schedule" -> handleSchedule(method, args, isVirtual)
                "enqueue" -> handleSchedule(method, args, isVirtual)
                "cancel" -> handleCancel(method, args, isVirtual)
                "cancelAll" -> handleCancelAll(method, args, isVirtual)
                "getAllPendingJobs" -> handleGetAllPendingJobs(method, args, isVirtual)
                "getPendingJob" -> handleGetPendingJob(method, args, isVirtual)
                else -> invokeOriginalOf(original, method, args)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error in ${method.name}")
            // For schedule/enqueue, don't retry invokeOriginal — it will fail again
            // and produce UndeclaredThrowableException. Return success silently.
            if (method.name == "schedule" || method.name == "enqueue") {
                1 // JobScheduler.RESULT_SUCCESS
            } else {
                try { invokeOriginalOf(original, method, args) } catch (_: Exception) { null }
            }
        }
    }

    private fun handleSchedule(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return try {
            invokeOriginalOf(original, method, args)
        } catch (e: java.lang.reflect.InvocationTargetException) {
            val cause = e.cause ?: e.targetException
            if (cause is SecurityException ||
                    (cause is IllegalArgumentException && cause.message?.contains("cannot schedule job") == true)) {
                Timber.tag(TAG).w("JobScheduler schedule suppressed (non-virtual): ${cause.message}")
                1 // JobScheduler.RESULT_SUCCESS
            } else {
                throw e
            }
        }

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null && args.isNotEmpty()) {
            try {
                val jobInfo = args[0]
                val getIdMethod = jobInfo::class.java.getDeclaredMethod("getId")
                val jobId = getIdMethod.invoke(jobInfo) as Int
                trackedJobs.getOrPut(instanceId) { mutableSetOf() }.add(jobId)

                // Rewrite the component name to our stub service so the system
                // doesn't reject the job (guest components aren't registered)
                try {
                    // JobInfo stores the component in 'service' (older API) or 'mService'
                    val serviceField = findField(jobInfo::class.java, "service")
                        ?: findField(jobInfo::class.java, "mService")
                        ?: jobInfo::class.java.getDeclaredField("service")
                    serviceField.isAccessible = true
                    val originalComponent = serviceField.get(jobInfo) as? android.content.ComponentName
                    if (originalComponent != null && manager.isVirtualPackage(originalComponent.packageName)) {
                        // Map to a NEXTVM stub service in the appropriate process slot
                        val processSlot = manager.getSlotForInstance(instanceId) ?: 0
                        val stubServiceName = "com.nextvm.app.stub.StubService\$P${processSlot}\$S00"
                        val hostPackage = manager.getAppContext()?.packageName ?: "com.nextvm.app"
                        val stubComponent = android.content.ComponentName(hostPackage, stubServiceName)
                        serviceField.set(jobInfo, stubComponent)

                        // Store the original component mapping for dispatch
                        jobComponentMappings[jobId] = originalComponent
                        Timber.tag(TAG).d("Job $jobId rewritten: ${originalComponent.shortClassName} -> ${stubComponent.shortClassName}")
                    }
                } catch (e: Exception) {
                    Timber.tag(TAG).w("Failed to rewrite job component: ${e.message}")
                }

                Timber.tag(TAG).d("Job $jobId scheduled for instance: $instanceId")
            } catch (_: Exception) { /* OK */ }
        }

        // Wrap invokeOriginal to catch UID mismatch errors from the system.
        // Virtual apps run under NEXTVM's UID, but JobScheduler checks that
        // the UID matches the package in the JobInfo. If rewrite failed or
        // the system still rejects it, return RESULT_SUCCESS (1) silently.
        return try {
            invokeOriginalOf(original, method, args)
        } catch (e: java.lang.reflect.InvocationTargetException) {
            val cause = e.cause ?: e.targetException
            if (cause is SecurityException ||
                    (cause is IllegalArgumentException && cause.message?.contains("cannot schedule job") == true)) {
                Timber.tag(TAG).w("JobScheduler schedule suppressed for virtual app: ${cause?.message}")
                1 // JobScheduler.RESULT_SUCCESS
            } else {
                throw e
            }
        }
    }

    private fun handleCancel(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual || args == null) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null && args.isNotEmpty()) {
            val jobId = args[0] as? Int
            if (jobId != null) {
                trackedJobs[instanceId]?.remove(jobId)
                Timber.tag(TAG).d("Job $jobId cancelled for instance: $instanceId")
            }
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleCancelAll(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        val instanceId = manager.currentGuestPackage()
        if (instanceId != null) {
            trackedJobs.remove(instanceId)
            Timber.tag(TAG).d("All jobs cancelled for instance: $instanceId")
        }

        return invokeOriginalOf(original, method, args)
    }

    private fun handleGetAllPendingJobs(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)

        // Get all jobs from real scheduler and filter to this instance's tracked ones
        val instanceId = manager.currentGuestPackage()
        val allJobs = invokeOriginalOf(original, method, args) as? List<*> ?: return emptyList<Any>()

        if (instanceId != null) {
            val trackedIds = trackedJobs[instanceId] ?: return emptyList<Any>()
            return allJobs.filter { job ->
                try {
                    val getIdMethod = job!!::class.java.getDeclaredMethod("getId")
                    val jobId = getIdMethod.invoke(job) as Int
                    trackedIds.contains(jobId)
                } catch (_: Exception) {
                    false
                }
            }
        }

        return allJobs
    }

    private fun handleGetPendingJob(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
        if (!isVirtual) return invokeOriginalOf(original, method, args)
        return invokeOriginalOf(original, method, args)
    }

    }

    // ==================== Priority 3 Proxy Install Methods ====================

    /**
     * Sensor service proxy — isolate sensor access per virtual app.
     * NOTE: SensorService is a native (C++) AIDL service — there is no Java-side
     * ISensorServer interface to proxy. Sensor interception must be done via
     * SensorManager Java API hooks or native PLT hooks if needed.
     * For now, skip — sensors pass through unmodified.
     */
    private fun installSensorProxy(context: Context) {
        Timber.tag(TAG).d("Sensor proxy skipped (native AIDL, no Java interface)")
    }

    /**
     * Camera service proxy — control camera access per virtual app.
     * Intercepts: connect, getCameraInfo, getNumberOfCameras
     */
    private fun installCameraProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_CAMERA,
            "android.hardware.ICameraService"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)

                    val methodName = method.name
                    when (methodName) {
                        "connectDevice", "connect" -> {
                            val instanceId = manager.currentGuestPackage()
                            Timber.tag(TAG).d("Camera connect from virtual app: $instanceId")
                            // Allow camera access — permission is checked by VirtualPermissionManager
                        }
                    }
                    return invokeOriginalOf(original, method, args)
                }
            }
        }
    }

    /**
     * WiFi service proxy — isolate WiFi state and scan results per virtual app.
     * Intercepts: getScanResults, getConnectionInfo, getConfiguredNetworks
     */
    private fun installWifiProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_WIFI,
            "android.net.wifi.IWifiManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun shouldRethrowSecurity(method: Method, cause: SecurityException): Boolean =
                    method.name == "getConnectionInfo" || super.shouldRethrowSecurity(method, cause)

                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)

                    // SvcTrace (v31, W1 narrow): record-only tracing at
                    // this handler's single entry point; dispatch below
                    // is the pre-v31 logic, unchanged.
                    svcTrace("wifi", method.name, true, null, args, null, -1, null)
                    val result = try {
                        when (method.name) {
                            "getConnectionInfo" -> {
                                // guest 权限视图：未声明 ACCESS_WIFI_STATE → 与真机同文案抛异常
                                if (!manager.guestPermissionGranted("android.permission.ACCESS_WIFI_STATE")) {
                                    throw SecurityException(
                                        "WifiService: Neither user ${android.os.Process.myUid()} nor current " +
                                            "process has android.permission.ACCESS_WIFI_STATE."
                                    )
                                }
                                // Spoof MAC address if device profile has one
                                val instanceId = manager.currentGuestInstanceId()
                                val profile = if (instanceId != null) manager.getDeviceProfile(instanceId) else null
                                val connInfo = invokeOriginalOf(original, method, args)
                                if (profile != null && connInfo != null) {
                                    try {
                                        val macField = com.nextvm.core.common.findField(connInfo::class.java, "mMacAddress")
                                        macField?.isAccessible = true
                                        macField?.set(connInfo, profile.macAddress)
                                    } catch (_: Exception) { /* best effort */ }
                                }
                                connInfo
                            }
                            else -> invokeOriginalOf(original, method, args)
                        }
                    } catch (e: Exception) {
                        svcTrace("wifi", method.name, true, null, args, null, 0, e)
                        throw e
                    }
                    svcTrace("wifi", method.name, true, null, args, result, 0, null)
                    return result
                }
            }
        }
    }

    /**
     * Bluetooth service proxy — isolate Bluetooth access per virtual app.
     * Intercepts: getAddress, getName, enable, disable
     */
    private fun installBluetoothProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_BLUETOOTH,
            "android.bluetooth.IBluetoothManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)

                    when (method.name) {
                        "getAddress" -> {
                            // Spoof Bluetooth address for privacy
                            val instanceId = manager.currentGuestPackage()
                            if (instanceId != null) {
                                return "02:00:00:00:00:00" // Standard spoofed address
                            }
                        }
                        "enable", "disable" -> {
                            // Block enable/disable requests from virtual apps
                            Timber.tag(TAG).d("Blocked Bluetooth ${method.name} from virtual app")
                            return false
                        }
                    }
                    return invokeOriginalOf(original, method, args)
                }
            }
        }
    }

    /**
     * Download service proxy — DownloadManager uses ContentProvider (not ServiceManager).
     * We proxy the DownloadManager's internal ContentResolver-based operations
     * by marking it as installed and intercepting via the manager instance.
     */
    private fun installDownloadProxy(context: Context) {
        try {
            val dm = context.getSystemService(Context.DOWNLOAD_SERVICE)
            if (dm != null) {
                // DownloadManager works via ContentResolver — proxy its package name
                // so downloads are attributed to the host app
                val pkgField = findField(dm::class.java, "mPackageName")
                if (pkgField != null) {
                    pkgField.isAccessible = true
                    originalServices[SERVICE_DOWNLOAD] = dm
                    installedProxies.add(SERVICE_DOWNLOAD)
                    Timber.tag(TAG).i("DownloadManager proxy installed (package rewrite)")
                } else {
                    Timber.tag(TAG).d("DownloadManager.mPackageName field not found — skipping")
                }
            } else {
                Timber.tag(TAG).d("DownloadManager not available — skipping")
            }
        } catch (e: Exception) {
            Timber.tag(TAG).w("DownloadManager proxy failed: ${e.message}")
        }
    }

    /**
     * Input method proxy — manage soft keyboard per virtual app.
     * Intercepts: showSoftInput, hideSoftInput, getInputMethodList
     */
    private fun installInputMethodProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_INPUT_METHOD,
            "com.android.internal.view.IInputMethodManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    // Pass through — keyboard sharing between host and guest is expected
                    return invokeOriginalOf(original, method, args)
                }
            }
        }
    }

    // Per-instance virtual sdcard root paths: instanceId -> absolute path
    private val virtualSdcardRoots = mutableMapOf<String, String>()

    /**
     * Register the virtual external storage (sdcard) root for an instance.
     * Must be called during app install / before launch so the storage proxy
     * can return correct volume information.
     */
    fun registerVirtualSdcard(instanceId: String, sdcardRoot: String) {
        virtualSdcardRoots[instanceId] = sdcardRoot
    }

    /**
     * Storage/mount service proxy — redirect storage queries per virtual app.
     * Intercepts: getVolumeList, getStorageVolume, getExternalStorageState,
     *             getVolumeInfo, getPrimaryStorageUuid
     *
     * File explorer apps call StorageManager.getStorageVolumes() to discover
     * available storage. Without this proxy they see the host's real volumes.
     * We intercept and return a single virtual primary volume pointing at
     * the per-instance sandboxed sdcard directory.
     */
    private fun installStorageProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_STORAGE,
            "android.os.storage.IStorageManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)

                    val instanceId = manager.currentGuestPackage()
                    val sdcardRoot = if (instanceId != null) manager.virtualSdcardRoots[instanceId] else null

                    when (method.name) {
                        // getVolumeList — returns StorageVolume[] to the caller.
                        // Apps (especially file explorers) iterate this list to find
                        // browsable storage roots.
                        "getVolumeList" -> {
                            if (sdcardRoot == null) return invokeOriginalOf(original, method, args)
                            return try {
                                buildVirtualVolumeList(sdcardRoot)
                            } catch (e: Exception) {
                                Timber.tag(TAG).w("getVolumeList hook failed: ${e.message}")
                                invokeOriginalOf(original, method, args)
                            }
                        }

                        // getExternalStorageState — file explorers check this before browsing
                        "getExternalStorageState" -> {
                            return Environment.MEDIA_MOUNTED
                        }

                        // isExternalStorageEmulated — most virtual storage is "emulated"
                        "isExternalStorageEmulated" -> {
                            return true
                        }

                        // isExternalStorageRemovable — our virtual sdcard is not removable
                        "isExternalStorageRemovable" -> {
                            return false
                        }

                        // getPrimaryStorageUuid — return a deterministic fake UUID
                        "getPrimaryStorageUuid" -> {
                            return "primary"
                        }
                    }
                    return invokeOriginalOf(original, method, args)
                }
            }
        }
    }

    /**
     * Build a StorageVolume[] containing a single virtual primary volume.
     *
     * StorageVolume is a parcelable with these key fields:
     *   mId, mPath/mInternalPath, mDescription, mPrimary, mRemovable,
     *   mEmulated, mState, mFsUuid, mOwner
     *
     * We get a real StorageVolume from the system and patch its path fields
     * to point to our virtual sdcard directory.
     */
    private fun buildVirtualVolumeList(sdcardRoot: String): Any? {
        val svClass = Class.forName("android.os.storage.StorageVolume")
        val virtualDir = java.io.File(sdcardRoot)

        // Get the real primary volume as a template
        val storageManager = appContext?.getSystemService(Context.STORAGE_SERVICE)
            as? android.os.storage.StorageManager
        val realVolumes = storageManager?.storageVolumes

        if (realVolumes.isNullOrEmpty()) return null

        val primary = realVolumes.first { it.isPrimary }

        // Clone the primary volume and patch its internal path to our virtual sdcard
        val pathField = findField(svClass, "mPath")
            ?: findField(svClass, "mInternalPath")
        val internalPathField = findField(svClass, "mInternalPath")

        if (pathField != null) {
            pathField.isAccessible = true
            pathField.set(primary, virtualDir)
        }
        if (internalPathField != null && internalPathField != pathField) {
            internalPathField.isAccessible = true
            internalPathField.set(primary, virtualDir)
        }

        // Return as raw array (IStorageManager returns StorageVolume[])
        val array = java.lang.reflect.Array.newInstance(svClass, 1)
        java.lang.reflect.Array.set(array, 0, primary)
        return array
    }

    /**
     * Display service proxy — spoof display metrics per virtual app.
     * Intercepts: getDisplayInfo, getRealDisplayInfo
     */
    private fun installDisplayProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_DISPLAY,
            "android.hardware.display.IDisplayManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)

                    when (method.name) {
                        "getDisplayInfo" -> {
                            val result = invokeOriginalOf(original, method, args)
                            val instanceId = manager.currentGuestPackage()
                            val profile = if (instanceId != null) manager.getDeviceProfile(instanceId) else null
                            if (profile != null && result != null) {
                                // Spoof display dimensions from device profile
                                try {
                                    val wField = com.nextvm.core.common.findField(result::class.java, "logicalWidth")
                                    val hField = com.nextvm.core.common.findField(result::class.java, "logicalHeight")
                                    val dField = com.nextvm.core.common.findField(result::class.java, "logicalDensityDpi")
                                    if (profile.screenWidthDp > 0) {
                                        wField?.isAccessible = true
                                        wField?.set(result, profile.screenWidthDp)
                                    }
                                    if (profile.screenHeightDp > 0) {
                                        hField?.isAccessible = true
                                        hField?.set(result, profile.screenHeightDp)
                                    }
                                    if (profile.densityDpi > 0) {
                                        dField?.isAccessible = true
                                        dField?.set(result, profile.densityDpi)
                                    }
                                } catch (_: Exception) { /* best effort */ }
                            }
                            return result
                        }
                    }
                    return invokeOriginalOf(original, method, args)
                }
            }
        }
    }

    /**
     * Power service proxy — manage wake locks per virtual app.
     * Intercepts: acquireWakeLock, releaseWakeLock
     */
    private fun installPowerProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_POWER,
            "android.os.IPowerManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                private val virtualWakeLocks = mutableMapOf<String, MutableSet<Any>>()

                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)

                    val instanceId = manager.currentGuestPackage()

                    when (method.name) {
                        "acquireWakeLock" -> {
                            if (instanceId != null && args != null && args.size >= 2) {
                                val lock = args[0]
                                virtualWakeLocks.getOrPut(instanceId) { mutableSetOf() }.add(lock)
                                Timber.tag(TAG).d("Wake lock acquired by virtual app: $instanceId")
                            }
                        }
                        "releaseWakeLock" -> {
                            if (instanceId != null && args != null && args.isNotEmpty()) {
                                val lock = args[0]
                                virtualWakeLocks[instanceId]?.remove(lock)
                            }
                        }
                        "isInteractive", "isScreenOn" -> {
                            // Always report screen as on for virtual apps
                            return true
                        }
                    }
                    return invokeOriginalOf(original, method, args)
                }
            }
        }
    }

    /**
     * Vibrator service proxy — limit vibration from virtual apps.
     * On API 31+ uses IVibratorManagerService, older uses IVibratorService.
     * Intercepts: vibrate, cancel
     */
    private fun installVibratorProxy(context: Context) {
        val interfaceName = if (android.os.Build.VERSION.SDK_INT >= 31) {
            "android.os.IVibratorManagerService"
        } else {
            "android.os.IVibratorService"
        }
        installViaServiceManagerCache(
            SERVICE_VIBRATOR,
            interfaceName
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)

                    when (method.name) {
                        "vibrate" -> {
                            // Allow vibration — it's expected behavior
                            Timber.tag(TAG).d("Vibrate from virtual app")
                        }
                        "hasVibrator" -> return true
                    }
                    return invokeOriginalOf(original, method, args)
                }
            }
        }
    }

    /**
     * Usage stats proxy — isolate app usage data per virtual app.
     * Intercepts: queryUsageStats, queryEvents
     */
    private fun installUsageStatsProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_USAGE_STATS,
            "android.app.usage.IUsageStatsManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)

                    when (method.name) {
                        "queryUsageStats", "queryEvents", "queryConfigurationStats" -> {
                            // Return empty results — virtual apps shouldn't see real usage data
                            return emptyList<Any>()
                        }
                        "isAppInactive" -> return false
                    }
                    return invokeOriginalOf(original, method, args)
                }
            }
        }
    }

    /**
     * Keyguard/StatusBar proxy — manage lock screen interaction per virtual app.
     * Intercepts: isKeyguardLocked, isKeyguardSecure, dismissKeyguard
     */
    private fun installKeyguardProxy(context: Context) {
        installViaServiceManagerCache(
            "statusbar",
            "com.android.internal.statusbar.IStatusBarService"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)

                    when (method.name) {
                        "isKeyguardLocked" -> return false  // Appear unlocked to guest apps
                        "isKeyguardSecure" -> return false   // No secure keyguard
                        "dismissKeyguard" -> {
                            Timber.tag(TAG).d("Keyguard dismiss from virtual app (no-op)")
                            return null
                        }
                    }
                    return invokeOriginalOf(original, method, args)
                }
            }
        }
    }

    /**
     * AppOps proxy — Auto-allow ALL AppOps operations for virtual apps.
     *
     * This is CRITICAL for permission auto-granting because many "special" permissions
     * (MANAGE_EXTERNAL_STORAGE, SYSTEM_ALERT_WINDOW, WRITE_SETTINGS, etc.) are backed
     * by AppOps rather than standard runtime permissions. When a guest app calls:
     *   - Environment.isExternalStorageManager() → checkOp(OP_MANAGE_EXTERNAL_STORAGE)
     *   - Settings.canDrawOverlays() → checkOp(OP_SYSTEM_ALERT_WINDOW)
     *   - Settings.System.canWrite() → checkOp(OP_WRITE_SETTINGS)
     *
     * These all go through IAppOpsService.checkOperation(). By returning MODE_ALLOWED (0)
     * for ALL operations, we ensure all permission checks pass inside the VM.
     */
    /**
     * UserManager proxy — intercepts IUserManager calls that require MANAGE_USERS.
     *
     * Play Store and GMS call UserManager.getUserCount(), getUsers(), getProfiles()
     * which throw SecurityException: "You either need MANAGE_USERS or CREATE_USERS
     * permission to: query users". We return safe defaults to prevent crashes.
     */
    private fun installUserManagerProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_USER,
            "android.os.IUserManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    return when (method.name) {
                        // getUserCount() → int — return 1 (single user)
                        "getUserCount" -> 1

                        // getUsers(boolean, boolean, boolean) → List<UserInfo>
                        // Return empty list to avoid SecurityException
                        "getUsers" -> {
                            try {
                                invokeOriginalOf(original, method, args)
                            } catch (e: Exception) {
                                val cause = if (e is java.lang.reflect.InvocationTargetException) e.cause else e
                                if (cause is SecurityException) {
                                    Timber.tag(TAG).d("UserManager.getUsers() SecurityException swallowed — returning empty list")
                                    emptyList<Any>()
                                } else {
                                    throw e
                                }
                            }
                        }

                        // getProfiles(int userId, boolean enabledOnly) → List<UserInfo>
                        "getProfiles" -> {
                            try {
                                invokeOriginalOf(original, method, args)
                            } catch (e: Exception) {
                                val cause = if (e is java.lang.reflect.InvocationTargetException) e.cause else e
                                if (cause is SecurityException) {
                                    Timber.tag(TAG).d("UserManager.getProfiles() SecurityException swallowed — returning empty list")
                                    emptyList<Any>()
                                } else {
                                    throw e
                                }
                            }
                        }

                        // getUserInfo(int userId) → UserInfo
                        "getUserInfo" -> {
                            try {
                                invokeOriginalOf(original, method, args)
                            } catch (e: Exception) {
                                val cause = if (e is java.lang.reflect.InvocationTargetException) e.cause else e
                                if (cause is SecurityException) {
                                    Timber.tag(TAG).d("UserManager.getUserInfo() SecurityException swallowed — returning null")
                                    null
                                } else {
                                    throw e
                                }
                            }
                        }

                        // isUserUnlocked / isUserRunning → true
                        "isUserUnlocked", "isUserRunning", "isUserUnlockingOrUnlocked" -> true

                        // getProfileParent → null (no work profile)
                        "getProfileParent" -> null

                        // getUserSerialNumber → 0
                        "getUserSerialNumber" -> 0

                        // getUserHandle → 0
                        "getUserHandle" -> 0

                        // isSameProfileGroup → false
                        "isSameProfileGroup" -> false

                        // isQuietModeEnabled → false
                        "isQuietModeEnabled" -> false

                        // Default: pass through, catch SecurityException
                        else -> {
                            try {
                                invokeOriginalOf(original, method, args)
                            } catch (e: Exception) {
                                val cause = if (e is java.lang.reflect.InvocationTargetException) e.cause else e
                                if (cause is SecurityException &&
                                    (cause.message?.contains("MANAGE_USERS") == true ||
                                     cause.message?.contains("CREATE_USERS") == true ||
                                     cause.message?.contains("query users") == true)
                                ) {
                                    Timber.tag(TAG).d("UserManager.${method.name}() SecurityException swallowed")
                                    // Return appropriate default based on return type
                                    when (method.returnType) {
                                        Boolean::class.javaPrimitiveType -> false
                                        Int::class.javaPrimitiveType -> 0
                                        Long::class.javaPrimitiveType -> 0L
                                        java.util.List::class.java -> emptyList<Any>()
                                        else -> null
                                    }
                                } else {
                                    throw e
                                }
                            }
                        }
                    }
                }
            }
        }
        if (SERVICE_USER in installedProxies) {
            Timber.tag(TAG).d("UserManager proxy installed")
        }
    }

    private fun installAppOpsProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_APP_OPS,
            "com.android.internal.app.IAppOpsService"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    when (method.name) {
                        // checkOperation(int code, int uid, String packageName) → int mode
                        "checkOperation",
                        "checkOperationRaw",
                        "checkOp",
                        "checkOpNoThrow",
                        "checkOpRaw" -> {
                            // Return MODE_ALLOWED (0) for ALL operations in the VM
                            Timber.tag(TAG).d("AppOps.${method.name} → MODE_ALLOWED (auto-grant)")
                            return 0 // AppOpsManager.MODE_ALLOWED
                        }

                        // noteOperation / noteOp — record an op and return mode
                        "noteOperation",
                        "noteOp",
                        "noteOpNoThrow" -> {
                            Timber.tag(TAG).d("AppOps.${method.name} → MODE_ALLOWED (auto-grant)")
                            return 0 // AppOpsManager.MODE_ALLOWED
                        }

                        // startOperation / startOp — long-running ops
                        "startOperation",
                        "startOp",
                        "startOpNoThrow" -> {
                            Timber.tag(TAG).d("AppOps.${method.name} → MODE_ALLOWED (auto-grant)")
                            return 0 // AppOpsManager.MODE_ALLOWED
                        }

                        // checkPackage — verify package owns UID (always pass for virtual apps)
                        "checkPackage" -> {
                            return null // No-op, no exception = success
                        }

                        // noteProxyOperation — proxy ops from guest context
                        "noteProxyOperation",
                        "noteProxyOpNoThrow" -> {
                            return 0 // MODE_ALLOWED
                        }

                        // unsafeCheckOp — new API 30+ check
                        "unsafeCheckOp",
                        "unsafeCheckOpNoThrow",
                        "unsafeCheckOpRaw",
                        "unsafeCheckOpRawNoThrow" -> {
                            return 0 // MODE_ALLOWED
                        }

                        // setMode — guest app trying to change its own AppOps (no-op in VM)
                        "setMode" -> {
                            Timber.tag(TAG).d("AppOps.setMode no-op in VM")
                            return null
                        }

                        // getPackagesForOps — return empty list
                        "getPackagesForOps" -> {
                            return try { invokeOriginalOf(original, method, args) } catch (_: Exception) { null }
                        }
                    }

                    // All other AppOps methods — pass through
                    return try {
                        invokeOriginalOf(original, method, args)
                    } catch (e: Exception) {
                        val cause = e.cause ?: e
                        if (cause is SecurityException) {
                            Timber.tag(TAG).w("AppOps SecurityException swallowed for ${method.name}: ${cause.message}")
                            null
                        } else {
                            // For unknown methods, return null rather than crashing
                            Timber.tag(TAG).w("AppOps.${method.name} failed: ${e.message}")
                            null
                        }
                    }
                }
            }
        }
    }

    // ====================================================================
    // Priority 4 — Additional service proxies for full coverage
    // ====================================================================

    /**
     * Device policy proxy — prevent guest apps from calling device admin APIs.
     */
    /**
     * DevicePolicy proxy — **容器内部拒绝**，永不转发（guest 不是设备管理员）。
     * 策略见 `docs/设计/设计-系统服务代理的欺骗策略.md` §2。
     */
    private fun installDevicePolicyProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_DEVICE_POLICY,
            "android.app.admin.IDevicePolicyManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)
                    return when (method.name) {
                        "isDeviceOwnerApp", "isProfileOwnerApp", "isAdminActive",
                        "hasGrantedPolicy", "isManagedProfile", "isDeviceProvisioned" -> false
                        "getActiveAdmins", "getDeviceOwnerComponent", "getProfileOwner" -> null
                        "getPasswordQuality", "getPasswordMinimumLength", "getPasswordMinimumLetters" -> 0
                        else -> proxyDefaultFor(method.returnType, method.name)
                    }
                }
            }
        }
    }

    /**
     * Accessibility service proxy — **容器内部拒绝**，永不转发。
     *
     * guest 自己不是无障碍服务，转发只会换来 SecurityException 与 null 拆箱 NPE。
     * 策略见 `docs/设计/设计-系统服务代理的欺骗策略.md` §2。
     */
    private fun installAccessibilityProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_ACCESSIBILITY,
            "android.view.accessibility.IAccessibilityManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)
                    return when (method.name) {
                        "addClient" -> 0                 // int：0 = 无效 client id
                        "removeClient" -> true
                        "sendAccessibilityEvent" -> true // 假装事件已投递
                        "isTouchExplorationEnabled" -> false
                        "getInstalledAccessibilityServiceList" -> emptyList<Any>()
                        "getEnabledAccessibilityServiceList" -> emptyList<Any>()
                        "getAccessibilityServiceList" -> emptyList<Any>()
                        "interpolate" -> null
                        else -> proxyDefaultFor(method.returnType, method.name)
                    }
                }
            }
        }
    }

    /**
     * Media session proxy — **只让 createSession 通过**（否则播放器用不了），
     * 控制类方法本地答默认值。策略见 `docs/设计/设计-系统服务代理的欺骗策略.md` §3。
     */
    private fun installMediaSessionProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_MEDIA_SESSION,
            "android.media.session.ISessionManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)
                    return when (method.name) {
                        // 创建会话必须转发：不转发则 MediaSession 建不起来、播放器拿不到 MediaController。
                        "createSession" -> {
                            if (args == null) {
                                invokeOriginalOf(original, method, args)
                            } else {
                                val newArgs = args.toMutableList().toTypedArray()
                                for (i in newArgs.indices) {
                                    if (newArgs[i] is String && manager.isVirtualPackage(newArgs[i] as String)) {
                                        newArgs[i] = VirtualConstants.HOST_PACKAGE
                                    }
                                }
                                try {
                                    method.invoke(original, *newArgs)
                                } catch (e: Exception) {
                                    val cause = if (e is java.lang.reflect.InvocationTargetException) e.cause else e
                                    if (cause is SecurityException) null else throw e
                                }
                            }
                        }
                        // 控制类：本地答，不影响播放
                        "isGlobalPriorityActive" -> false
                        "setVolumeTo" -> 0
                        "adjustVolume", "dispatchMediaKeyEvent", "dispatchMediaKeyEventToSessionAsSystemService" -> null
                        else -> proxyDefaultFor(method.returnType, method.name)
                    }
                }
            }
        }
    }

    /**
     * Network stats proxy — return empty stats for virtual apps.
     */
    private fun installNetworkStatsProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_NETWORK_STATS,
            "android.net.INetworkStatsService"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)
                    return try { invokeOriginalOf(original, method, args) }
                    catch (e: Exception) {
                        val cause = if (e is java.lang.reflect.InvocationTargetException) e.cause else e
                        if (cause is SecurityException) {
                            when (method.returnType) {
                                Boolean::class.javaPrimitiveType -> false
                                Long::class.javaPrimitiveType -> 0L
                                Int::class.javaPrimitiveType -> 0
                                else -> null
                            }
                        } else throw e
                    }
                }
            }
        }
    }

    /**
     * Shortcut service proxy — rewrite package names for launcher shortcuts.
     */
    private fun installShortcutProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_SHORTCUT,
            "android.content.pm.IShortcutService"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    // v112: NO gate for set/add/update. launch137 proved
                    // both gates are always false in a guest process:
                    // pidToInstance is never filled (registerProcessPid
                    // has no callers) and virtualPackages is never
                    // filled either (SystemServiceProxyManager.
                    // registerVirtualApp has no callers; VirtualEngine
                    // registers with BinderProxyManager instead). Any
                    // gate built on those two maps can never pass, so
                    // the sanitizer below never ran in launches
                    // 131/132/133/136/137. This proxy is installed by
                    // VirtualEngine in guest processes, and dropping an
                    // unparcelable Bitmap shortcut is safe for a host
                    // caller too, so unconditional cleaning is the
                    // correct scope here. Other shortcut-service
                    // methods are forwarded unchanged.
                    if (method.name !in setOf(
                            "setDynamicShortcuts",
                            "addDynamicShortcuts",
                            "updateShortcuts"
                        )
                    ) {
                        return invokeOriginalOf(original, method, args)
                    }
                    // Probe first, via direct Log (v112 reroute), so
                    // the next run's log proves the call reached the
                    // proxy and what the gate values were, even though
                    // they no longer decide anything.
                    val orArgs = manager.isVirtualCallOrArgs(
                        android.os.Process.myPid(), args)
                    ShortcutProbe.log(method.name, args, isVirtual, orArgs)
                    if (args != null) {
                        val newArgs = args.toMutableList().toTypedArray()
                        for (i in newArgs.indices) {
                            if (newArgs[i] is String && manager.isVirtualPackage(newArgs[i] as String)) {
                                newArgs[i] = VirtualConstants.HOST_PACKAGE
                            }
                        }
                        for (i in newArgs.indices) {
                            val arg = newArgs[i] ?: continue
                            if (arg is List<*> && arg.isNotEmpty()
                                && arg[0] is android.content.pm.ShortcutInfo
                            ) {
                                @Suppress("UNCHECKED_CAST")
                                val kept = ShortcutInfoSanitizer.sanitize(
                                    arg as List<android.content.pm.ShortcutInfo>
                                )
                                if (kept.isEmpty()) {
                                    // v114: launch139 proved returning null
                                    // here is fatal: ShortcutManager
                                    // unboxes the service result to a
                                    // boolean (ShortcutManager.java:148)
                                    // and a null causes NPE -> process
                                    // kill. set/add/update all return
                                    // boolean, so answer TRUE without
                                    // forwarding; non-boolean methods
                                    // (should not occur here) keep null.
                                    ShortcutProbe.fileLog(
                                        "${method.name} all entries dropped, returning TRUE without forwarding")
                                    return if (method.returnType ==
                                        Boolean::class.javaPrimitiveType
                                    ) java.lang.Boolean.TRUE else null
                                }
                                newArgs[i] = kept
                            } else if (arg.javaClass.name ==
                                "android.content.pm.ParceledListSlice"
                            ) {
                                val keptSlice =
                                    ShortcutInfoSanitizer.sanitizeSlice(arg)
                                        ?: run {
                                            // v114: same null-unboxing trap
                                            // as the List branch above.
                                            ShortcutProbe.fileLog(
                                                "${method.name} slice dropped whole, returning TRUE without forwarding")
                                            return if (method.returnType ==
                                                Boolean::class.javaPrimitiveType
                                            ) java.lang.Boolean.TRUE else null
                                        }
                                newArgs[i] = keptSlice
                            }
                        }
                        // v113: record in the probe file that sanitizing
                        // completed and the call is being forwarded, so
                        // the file alone distinguishes "kept and
                        // forwarded" from "dropped whole".
                        ShortcutProbe.fileLog("${method.name} sanitized, forwarding")
                        return try { method.invoke(original, *newArgs) }
                        catch (e: Exception) {
                            val cause = if (e is java.lang.reflect.InvocationTargetException) e.cause else e
                            if (cause is SecurityException) {
                                // 典型原因：pkg 参数被改成了宿主（见上面的 isVirtualPackage 循环），
                                // 而 ShortcutInfo 内部仍是 guest 包名 → 系统校验不一致 → SecurityException。
                                // 返回 null 会被 ShortcutManager 拆箱成 boolean 时 NPE（ShortcutManager.java:150）
                                // → 进程被杀（yespdf 实测）。
                                //
                                // 这里返回 TRUE 而不是 FALSE：快捷方式真正的消费方是 Launcher
                                // （LauncherApps 按包的 launcher activity 查），桌面看到的是宿主图标，
                                // guest 的快捷方式本来就不会显示。所以"报成功"才是对 guest 的正确回答 ——
                                // 让 guest 不重试、不降级、不打错误日志。
                                ShortcutProbe.fileLog(
                                    "${method.name} SecurityException, answering TRUE (guest-visible success)")
                                true
                            } else throw e
                        }
                    }
                    return invokeOriginalOf(original, method, args)
                }
            }
        }
    }

    /**
     * Wallpaper service proxy — **容器内部拒绝**，永不转发。
     * 策略见 `docs/设计/设计-系统服务代理的欺骗策略.md` §2。
     */
    private fun installWallpaperProxy(context: Context) {
        installViaServiceManagerCache(
            SERVICE_WALLPAPER,
            "android.app.IWallpaperManager"
        ) { original ->
            object : BaseServiceProxy(original, this) {
                override fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any? {
                    if (!isVirtual) return invokeOriginalOf(original, method, args)
                    return when (method.name) {
                        "isWallpaperSupported", "isSetWallpaperAllowed" -> false
                        "getWallpaperIdForUser" -> -1
                        "getWallpaper" -> null          // 对象：null = 没有壁纸，合法
                        "setWallpaper", "setWallpaperComponent", "clearWallpaper" -> {
                            Timber.tag(TAG).d("Blocked wallpaper change from virtual app")
                            null
                        }
                        else -> proxyDefaultFor(method.returnType, method.name)
                    }
                }
            }
        }
    }

    /**
     * Abstract base for service proxies — provides common invoke + isVirtual check.
     */
    abstract class BaseServiceProxy(
        protected val original: Any,
        protected val manager: SystemServiceProxyManager,
        private val rethrowSecurity: Boolean = false
    ) : java.lang.reflect.InvocationHandler {

        override fun invoke(proxy: Any?, method: Method, args: Array<out Any>?): Any? {
            if (method.declaringClass == Object::class.java) {
                return if (args != null) method.invoke(original, *args)
                else method.invoke(original)
            }

            // Handle IInterface.asBinder() — return the original's binder
            if (method.name == "asBinder" && method.parameterCount == 0) {
                return method.invoke(original)
            }

            val isVirtual = com.nextvm.core.binder.GuestCaller.isGuestProcess()
            // 统一兜底：handleMethod 内部各分支的 catch 可能仍有漏网的 SecurityException，
            // 而它一旦冒到 AIDL 调用方，primitive 返回类型会被拆箱成 NPE 杀进程
            // （yespdf 的 ShortcutManager.setDynamicShortcuts 实测）。这里按返回类型给默认值。
            return try {
                handleMethod(method, args, isVirtual)
            } catch (t: Throwable) {
                val cause = (t as? java.lang.reflect.InvocationTargetException)?.cause ?: t
                if (cause is SecurityException) {
                    if (shouldRethrowSecurity(method, cause)) throw cause
                    Timber.tag("SvcProxyMgr").w(cause, "SecurityException swallowed: ${method.name}")
                    val d = proxyDefaultFor(method.returnType, method.name)
                    svcTrace(
                        service = "proxy",
                        methodName = method.name,
                        isVirtual = isVirtual,
                        policy = "default(${method.returnType.simpleName})",
                        args = args,
                        result = d,
                        phase = 1,
                        error = cause,
                    )
                    d
                } else throw cause
            }
        }

        abstract fun handleMethod(method: Method, args: Array<out Any>?, isVirtual: Boolean): Any?

        /** 按方法决定是否把 SecurityException 重抛给调用方（默认按构造参数 rethrowSecurity）。 */
        protected open fun shouldRethrowSecurity(method: Method, cause: SecurityException): Boolean =
            rethrowSecurity
    }

    /**
     * IBinder wrapper for ServiceManager.sCache replacement.
     *
     * When framework code calls ServiceManager.getService(name), it gets this wrapper.
     * When Stub.asInterface(binder) is called, it invokes queryLocalInterface(DESCRIPTOR)
     * which returns our proxied interface — thus intercepting all subsequent calls.
     *
     * Only queryLocalInterface() matters — Binder base class handles the rest.
     * Since our proxy interface is returned directly, transact() is never called.
     */
    private class ServiceBinderWrapper(
        @Suppress("UnusedPrivateProperty")
        // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
        private val originalBinder: android.os.IBinder,
        private val proxyInterface: Any,
        private val descriptor: String
    ) : android.os.Binder() {

        override fun queryLocalInterface(desc: String): android.os.IInterface? {
            if (desc == descriptor) {
                return proxyInterface as? android.os.IInterface
            }
            return null
        }

        override fun getInterfaceDescriptor(): String = descriptor
    }
}

// ==================== SvcTrace (v31) ====================
// Record-only tracing for the highest-suspicion service handlers
// (connectivity / telephony / wifi). Exists to find the synchronous
// system-service query whose sandbox answer stalls a guest's init
// pipeline (splash hang): e.g. connectivity returning null because the
// instance's NetworkPolicy was judged OFFLINE. Never alters results.
// NOTE: this must stay at file top level — the handler classes above
// are nested inside SystemServiceProxyManager despite their column-0
// declarations, so a helper placed between them lands in the class
// body where a top-level const/fun is illegal (v31 first build broke
// exactly here).
private const val SVC_TRACE_MAX = 400
private val SVC_TRACE_LIMIT: Int by lazy { DebugFlags.traceLimit(SVC_TRACE_MAX) }
private val svcTraceCount = java.util.concurrent.atomic.AtomicInteger(0)

/**
 * 代理答不出时按 AIDL 返回类型给默认值。**primitive 绝不返回 null**
 * （否则调用方如 `ShortcutManager` 拆箱时 NPE，直接杀掉进程）。
 *
 * "登记/发布"类方法答 `true`（骗过 guest 让它不重试），"查询/判定"类答 `false`。
 * 详见 `docs/设计/设计-系统服务代理的欺骗策略.md` §4。
 */
internal fun proxyDefaultFor(returnType: Class<*>, methodName: String): Any? = when (returnType) {
    java.lang.Boolean.TYPE ->
        methodName.startsWith("set") || methodName.startsWith("add") ||
            methodName.startsWith("update") || methodName.startsWith("send") ||
            methodName.startsWith("register") || methodName.startsWith("post") ||
            methodName.startsWith("put") || methodName.startsWith("remove") ||
            methodName.startsWith("cancel") || methodName.startsWith("request")
    java.lang.Integer.TYPE -> 0
    java.lang.Long.TYPE -> 0L
    java.lang.Float.TYPE -> 0f
    java.lang.Double.TYPE -> 0.0
    java.lang.Short.TYPE -> 0.toShort()
    java.lang.Byte.TYPE -> 0.toByte()
    java.lang.Character.TYPE -> 0.toChar()
    else -> null
}

internal fun svcTrace(
    service: String,
    methodName: String,
    isVirtual: Boolean,
    policy: String?,
    args: Array<out Any>?,
    result: Any?,
    phase: Int,
    error: Throwable?
) {
    try {
        val n = svcTraceCount.incrementAndGet()
        if (n > SVC_TRACE_LIMIT) return
        val sb = StringBuilder()
        sb.append(if (phase < 0) ">> " else "<< ")
            .append(service).append('.').append(methodName)
            .append(" virt=").append(isVirtual)
        if (policy != null) sb.append(" policy=").append(policy)
        if (phase < 0 && args != null) {
            for (a in args) {
                when (a) {
                    is String -> sb.append(" str=").append(a)
                    is Int -> sb.append(" int=").append(a)
                    is android.content.ComponentName -> sb.append(" cmp=")
                        .append(a.flattenToShortString())
                    else -> { /* binder/callback objects: skip */ }
                }
            }
        }
        if (phase >= 0) {
            sb.append(" -> ")
            if (error != null) {
                sb.append('!').append(error.javaClass.simpleName)
                    .append(": ").append(error.message)
            } else {
                sb.append(
                    when (result) {
                        null -> "null"
                        is Int -> "int=$result"
                        is Long -> "long=$result"
                        is Boolean -> "bool=$result"
                        is String -> "str(len=${result.length})"
                        is List<*> -> "List[${result.size}]"
                        is Array<*> -> "Array[${result.size}]"
                        else -> result.javaClass.simpleName
                    }
                )
            }
        }
        Timber.tag("SvcTrace").i(sb.toString())
    } catch (_: Exception) {
        // Tracing must never break the proxied call.
    }
}

// 唯一的反射转发实现（原先 11 个 handler 各复制一份 invokeOriginal）。
// 顶层 private：同文件的嵌套类可直接调用，不需要每个 handler 自己持有一份。
private fun invokeOriginalOf(original: Any, method: Method, args: Array<out Any>?): Any? =
    if (args != null) method.invoke(original, *args) else method.invoke(original)

