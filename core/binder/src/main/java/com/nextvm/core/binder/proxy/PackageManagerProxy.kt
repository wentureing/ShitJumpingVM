package com.nextvm.core.binder.proxy

import android.content.Context
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.ApplicationInfo
import com.nextvm.core.binder.VirtualCallerResolver
import com.nextvm.core.common.DebugFlags
import com.nextvm.core.binder.proxy.packagemanager.GmsPackagePolicy
import com.nextvm.core.binder.proxy.packagemanager.HostPackageQuery
import com.nextvm.core.binder.proxy.packagemanager.PackageInfoFactory
import com.nextvm.core.binder.proxy.packagemanager.PackageVisibilityPolicy
import com.nextvm.core.binder.proxy.packagemanager.WebViewCallerDetector
import com.nextvm.core.binder.proxy.packagemanager.PmTracer
import com.nextvm.core.model.GmsServiceRouter
import com.nextvm.core.model.VirtualApp
import com.nextvm.core.binder.proxy.identity.GuestPermissionDecision
import com.nextvm.core.systemserviceproxy.packagemanager.VirtualPackageManagerService
import timber.log.Timber
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method

/**
 * PackageManagerProxy — Intercepts all IPackageManager IPC calls.
 *
 * Based on Android 16 IPackageManager.aidl analysis:
 * - getPackageInfo: Return virtual package info for installed virtual apps
 * - getApplicationInfo: Return virtual app info
 * - getActivityInfo: Return virtual activity info
 * - resolveIntent: Resolve against virtual component registry
 * - queryIntentActivities: Include virtual app activities
 * - checkPermission: Check against virtual permission policy
 */
class PackageManagerProxy(
    private val original: Any,
    private val context: Context,
    private val virtualPm: VirtualPackageManagerService,
    private val callerResolver: VirtualCallerResolver
) : InvocationHandler {

    init {
        activeInstance = this
        HostPackageQuery.attach(original)
    }

    companion object {
        private const val TAG = "PMProxy"

        @Volatile var activeInstance: PackageManagerProxy? = null
        @Suppress("UnusedPrivateProperty")
        // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
        private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
    }

    private val tracer = PmTracer()

    // Virtual app registry
    @Suppress("UnusedPrivateProperty")
    // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
    private val virtualApps = mutableMapOf<String, VirtualApp>()

    private val infoFactory = PackageInfoFactory(context, virtualPm)

    private val gmsPolicy = GmsPackagePolicy()

    /**
     * Set the GMS service router. Enables returning synthesized
     * PackageInfo for GMS packages (com.google.android.gms, etc.)
     * when guest apps query them via getPackageInfo().
     */
    fun setGmsRouter(router: GmsServiceRouter) {
        gmsPolicy.attach(router)
    }

    fun registerApp(app: VirtualApp) {
        // Package data is registered by VirtualEngine in VirtualPackageManagerService.
        // Keep this callback for BinderProxyManager compatibility, but do not
        // maintain a second PackageInfo registry here.
        Timber.tag(TAG).d("Binder registration observed for ${app.packageName}")
    }

    /** 当前进程是否为 guest 进程（供 ActivityBinderWrap 的跨包启动门判定）。 */
    fun isGuestCaller(): Boolean = callerResolver.isGuestProcess()

    /** 当前进程对应 guest 的 instanceId（非 guest 进程返回 null）。 */
    fun currentGuestInstanceId(): String? = callerResolver.currentInstanceId()

    fun unregisterApp(packageName: String) {
        Timber.tag(TAG).d("Binder unregistration observed for $packageName")
    }

    /** Get theme resource ID for a specific activity (falls back to application theme). */
    fun getActivityTheme(packageName: String, activityName: String): Int =
        infoFactory.activityTheme(packageName, activityName)

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        // PmTrace (v31): wrap the real dispatch; record-only, never
        // alters arguments, results, or exception behavior.
        val traced = try {
            callerResolver.isGuestProcess()
        } catch (_: Exception) {
            false
        }
        if (traced) tracer.enter(method.name, args)
        return try {
            val result = invokeDispatch(proxy, method, args)
            if (traced) tracer.exit(method.name, args, result, null)
            result
        } catch (e: Exception) {
            if (traced) tracer.exit(method.name, args, null, e)
            throw e
        }
    }

    private fun invokeDispatch(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        val methodName = method.name

        return try {
            when (methodName) {
                "getPackageInfo" -> handleGetPackageInfo(method, args)
                "getApplicationInfo" -> handleGetApplicationInfo(method, args)
                "getActivityInfo" -> handleGetActivityInfo(method, args)
                "resolveIntent" -> handleResolveIntent(method, args)
                "queryIntentActivities" -> handleQueryIntentActivities(method, args)
                "getInstalledPackages" -> handleGetInstalledPackages(method, args)
                "getInstalledApplications" -> handleGetInstalledApplications(method, args)
                "getPackageUid" -> handleGetPackageUid(method, args)
                "getTargetSdkVersion" -> handleGetTargetSdkVersion(method, args)
                "getPackagesForUid" -> handleGetPackagesForUid(method, args)
                "checkPermission" -> handleCheckPermission(method, args)
                "checkUidPermission" -> handleCheckUidPermission(method, args)

                // Splash screen APIs — guest app can't own its package at system level.
                // These throw SecurityException ("Calling uid XXXX does not own package")
                // because the virtual app runs under NEXTVM's UID, not its own.
                // Safe to no-op: splash screen theming is not meaningful in virtual env.
                "setSplashScreenTheme",
                "setSplashScreenStyle",
                "reportSplashScreenAttached" -> {
                    Timber.tag(TAG).d("SplashScreen API $methodName no-op for virtual guest (pkg=${args?.getOrNull(0)})")
                    null
                }

                // setComponentEnabledSetting — guest app tries to enable/disable its own
                // components (e.g. WorkManager's SystemJobService) but those components
                // belong to the guest package which isn't actually installed on the system.
                // NEXTVM's UID can't modify another package's components → SecurityException.
                // Safe to silently no-op.
                "setComponentEnabledSetting" -> {
                    Timber.tag(TAG).d("setComponentEnabledSetting no-op for virtual guest (component=${args?.getOrNull(0)})")
                    null
                }

                else -> invokeOriginal(method, args)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error in proxy method: $methodName")
            // For SecurityExceptions from virtual app operations, swallow rather than propagate
            val cause = if (e is java.lang.reflect.InvocationTargetException) e.cause else e
            if (cause is SecurityException) {
                Timber.tag(TAG).w(cause, "PM SecurityException swallowed for $methodName: ${cause.message}")
                null
            } else if (callerResolver.isGuestProcess() && isGuestIsolatedMethod(methodName)) {
                // Never recover an isolation failure by forwarding the same
                // request to the real PMS; that would leak the main-profile
                // package list after a proxy-side error.
                if (methodName == "getInstalledPackages" ||
                    methodName == "getInstalledApplications" ||
                    methodName == "queryIntentActivities"
                ) {
                    wrapListReturnValue(method.returnType, emptyList<Any>())
                } else {
                    null
                }
            } else {
                invokeOriginal(method, args)
            }
        }
    }

    private fun handleGetPackageInfo(method: Method, args: Array<out Any>?): Any? {
        if (args == null || args.isEmpty()) return invokeOriginal(method, args)

        val packageName = args[0] as? String
        val flags = extractFlags(args, 1)

        // The virtual service is the source of truth for Guest package data.
        if (packageName != null && virtualPm.isVirtualPackage(packageName)) {
            if (!PackageVisibilityPolicy.isVirtualPackageVisible(
                    context, callerResolver.currentInstanceId(), packageName
                )
            ) {
                Timber.tag(TAG).d("Hiding virtual PackageInfo from Guest: $packageName")
                return null
            }
            val info = infoFactory.virtualPackageInfo(packageName, flags)
            Timber.tag(TAG).d("Returning virtual PackageInfo for $packageName")
            return info
        }

        // Do not expose arbitrary main-profile packages to Guest code. System
        // packages are still allowed because Android libraries commonly query
        // them directly, while user-installed host packages remain hidden.
        if (callerResolver.isGuestProcess() && packageName != null) {
            if (PackageVisibilityPolicy.isContainerPackageName(packageName)) {
                if (!DebugFlags.isOn(DebugFlags.HIDE_HOST_PKG, true)) {
                    return invokeOriginal(method, args)
                }
                // 只有 WebView（Chromium）需要它（BuildInfo 查宿主包名，null 会 ExceptionInInitializerError）；
                // 其它调用方（app/SDK）一律隐藏，不让他们知道 com.nextvm.app 存在。
                if (isWebViewCaller()) {
                    val guestPkg = callerResolver.currentGuestPackageName()
                    if (guestPkg != null && virtualPm.isVirtualPackage(guestPkg)) {
                        Timber.tag(TAG).d("Mapping container PackageInfo $packageName -> $guestPkg (webview caller)")
                        return infoFactory.virtualPackageInfo(guestPkg, flags)
                    }
                }
                Timber.tag(TAG).d("Hiding container PackageInfo from Guest: $packageName")
                return null
            }
            if (gmsPolicy.isGmsPackage(packageName)) {
                return gmsPolicy.packageInfoForGuest(packageName) {
                    invokeOriginal(method, args) as? PackageInfo
                }
            }
            val realInfo = invokeOriginal(method, args) as? PackageInfo
            // 2026-12-15：每 guest 的可见宿主包白名单（<guest files>/package-config.json，容器生成、可改）
            val hostSystem = realInfo?.applicationInfo?.flags?.and(ApplicationInfo.FLAG_SYSTEM) != 0
            val inWhitelist = PackageVisibilityPolicy
                .shouldExposeHostPackage(context, callerResolver.currentInstanceId(), packageName, hostSystem)
            return if (inWhitelist) {
                realInfo
            } else {
                Timber.tag(TAG).d("Hiding host PackageInfo from Guest: $packageName")
                null
            }
        }

        // Check GMS packages — pass through to real PM first (preserves caller's flags
        // like GET_SIGNING_CERTIFICATES needed by GoogleSignatureVerifier), fall back to
        // synthesis only when GMS isn't installed on the host device.
        gmsPolicy.packageInfoForHost(packageName) {
            invokeOriginal(method, args) as? PackageInfo
        }?.let { return it }

        return invokeOriginal(method, args)
    }

    private fun handleGetApplicationInfo(method: Method, args: Array<out Any>?): Any? {
        if (args == null || args.isEmpty()) return invokeOriginal(method, args)

        val packageName = args[0] as? String
        val flags = extractFlags(args, 1)
        if (packageName != null && virtualPm.isVirtualPackage(packageName)) {
            if (!PackageVisibilityPolicy.isVirtualPackageVisible(
                    context, callerResolver.currentInstanceId(), packageName
                )
            ) {
                Timber.tag(TAG).d("Hiding virtual ApplicationInfo from Guest: $packageName")
                return null
            }
            val appInfo = infoFactory.virtualApplicationInfo(packageName, flags)
            Timber.tag(TAG).d("Returning virtual ApplicationInfo for $packageName")
            return appInfo
        }

        // GMS packages — return applicationInfo from synthesized PackageInfo
        gmsPolicy.applicationInfo(packageName)?.let {
            Timber.tag(TAG).d("Returning synthesized GMS ApplicationInfo for $packageName")
            return it
        }

        if (callerResolver.isGuestProcess() && packageName != null) {
            if (PackageVisibilityPolicy.isContainerPackageName(packageName)) {
                if (!DebugFlags.isOn(DebugFlags.HIDE_HOST_PKG, true)) {
                    return invokeOriginal(method, args)
                }
                if (isWebViewCaller()) {
                    val guestPkg = callerResolver.currentGuestPackageName()
                    if (guestPkg != null && virtualPm.isVirtualPackage(guestPkg)) {
                        Timber.tag(TAG).d("Mapping container ApplicationInfo $packageName -> $guestPkg (webview caller)")
                        return infoFactory.virtualApplicationInfo(guestPkg, flags)
                    }
                }
                Timber.tag(TAG).d("Hiding container ApplicationInfo from Guest: $packageName")
                return null
            }
            val realInfo = invokeOriginal(method, args) as? ApplicationInfo
            val hostSystem = realInfo?.flags?.and(ApplicationInfo.FLAG_SYSTEM) != 0
            val visible = PackageVisibilityPolicy.shouldExposeHostPackage(
                context, callerResolver.currentInstanceId(), packageName, hostSystem
            )
            return if (visible) {
                realInfo
            } else {
                Timber.tag(TAG).d("Hiding host ApplicationInfo from Guest: $packageName")
                null
            }
        }

        // Host package — inject GMS version metadata so Google Play Services SDKs
        // inside virtual apps don't throw GooglePlayServicesMissingManifestValueException.
        // Many SDKs call context.getPackageName() which returns the host package name,
        // then check getApplicationInfo(hostPkg).metaData for com.google.android.gms.version.
        if (packageName != null && virtualPm.getAllPackageNames().isNotEmpty() &&
            packageName == context.packageName &&
            !PackageVisibilityPolicy.isContainerPackageName(packageName)
        ) {
            val result = invokeOriginal(method, args) as? ApplicationInfo
            if (result != null) {
                val meta = result.metaData ?: android.os.Bundle()
                if (!meta.containsKey("com.google.android.gms.version")) {
                    meta.putInt("com.google.android.gms.version", 243431006)
                    result.metaData = meta
                    Timber.tag(TAG).d("Injected GMS version metadata into host ApplicationInfo")
                }
                return result
            }
        }

        return invokeOriginal(method, args)
    }

    private fun handleGetActivityInfo(method: Method, args: Array<out Any>?): Any? {
        val component = args?.firstOrNull { it is ComponentName } as? ComponentName
        if (component != null && virtualPm.isVirtualPackage(component.packageName)) {
            if (!PackageVisibilityPolicy.isVirtualPackageVisible(
                    context, callerResolver.currentInstanceId(), component.packageName
                )
            ) {
                return null
            }
            return infoFactory.virtualActivityInfo(component, extractFlags(args, 1))
        }
        if (callerResolver.isGuestProcess() && component != null &&
            !isSystemPackage(component.packageName) &&
            !PackageVisibilityPolicy.isContainerPackageName(component.packageName)
        ) {
            if (!PackageVisibilityPolicy.shouldExposeHostPackage(
                    context, callerResolver.currentInstanceId(), component.packageName, false
                )
            ) {
                return null
            }
        }
        return invokeOriginal(method, args)
    }

    private fun handleResolveIntent(method: Method, args: Array<out Any>?): Any? {
        val intent = args?.firstOrNull { it is Intent } as? Intent
        if (callerResolver.isGuestProcess()) {
            val virtual = intent?.let { virtualPm.resolveActivity(it) }
            if (virtual != null || intent == null) return virtual
            if (isWhitelistedHostTarget(intent)) return invokeOriginal(method, args)
            return virtual
        }
        return invokeOriginal(method, args)
    }

    private fun handleQueryIntentActivities(method: Method, args: Array<out Any>?): Any? {
        val intent = args?.firstOrNull { it is Intent } as? Intent
        if (callerResolver.isGuestProcess()) {
            if (intent != null && isWhitelistedHostTarget(intent) &&
                virtualPm.queryIntentActivities(intent).isEmpty()
            ) {
                return invokeOriginal(method, args)
            }
            val results = intent?.let { virtualPm.queryIntentActivities(it) } ?: emptyList()
            Timber.tag(TAG).d(
                "Guest queryIntentActivities(${intent?.action}, ${intent?.component}) -> " +
                    results.mapNotNull { it.activityInfo?.packageName }
            )
            return wrapListReturnValue(method.returnType, results)
        }
        return invokeOriginal(method, args)
    }

    /** 显式指向「白名单内宿主包」的 intent（非虚拟包、非系统包）→ 允许走真实 AMS。 */
    private fun isWhitelistedHostTarget(intent: Intent): Boolean {
        val pkg = intent.component?.packageName ?: intent.`package` ?: return false
        if (virtualPm.isVirtualPackage(pkg)) return false
        if (isSystemPackage(pkg) || pkg == context.packageName ||
            PackageVisibilityPolicy.isContainerPackageName(pkg)
        ) return false
        return PackageVisibilityPolicy.shouldExposeHostPackage(
            context, callerResolver.currentInstanceId(), pkg, false
        )
    }

    private fun handleGetInstalledPackages(method: Method, args: Array<out Any>?): Any? {
        if (callerResolver.isGuestProcess()) {
            val flags = extractFlags(args)
            val virtual = virtualPm.getInstalledPackages(flags)
            val host = hostVisiblePackages(flags)
            val merged = LinkedHashMap<String, PackageInfo>()
            for (p in host) p.packageName?.let { merged[it] = p }
            for (p in virtual) p.packageName?.let { merged[it] = p }
            Timber.tag(TAG).d(
                "Guest getInstalledPackages -> virtual=${virtual.size} host=${host.size} total=${merged.size}"
            )
            return wrapListReturnValue(method.returnType, merged.values.toList())
        }
        return invokeOriginal(method, args)
    }

    private fun handleGetInstalledApplications(method: Method, args: Array<out Any>?): Any? {
        if (callerResolver.isGuestProcess()) {
            val flags = extractFlags(args)
            val virtual = virtualPm.getInstalledApplications(flags)
            val host = hostVisibleApplications(flags)
            val merged = LinkedHashMap<String, ApplicationInfo>()
            for (a in host) a.packageName?.let { merged[it] = a }
            for (a in virtual) a.packageName?.let { merged[it] = a }
            Timber.tag(TAG).d(
                "Guest getInstalledApplications -> virtual=${virtual.size} host=${host.size} total=${merged.size}"
            )
            return wrapListReturnValue(method.returnType, merged.values.toList())
        }
        return invokeOriginal(method, args)
    }

    /** 宿主快照（hostPackages）+ 可见性过滤后的真实 PackageInfo（2026-12-17 用户同意复用快照）。 */
    private fun hostVisiblePackages(flags: Int): List<PackageInfo> =
        try {
            val instanceId = callerResolver.currentInstanceId()
            HostPackageQuery.installedPackages(flags).filter { p ->
                val name = p.packageName ?: return@filter false
                !PackageVisibilityPolicy.isContainerPackageName(name) &&
                    PackageVisibilityPolicy.isHostPackageVisible(context, instanceId, name, false)
            }
        } catch (_: Throwable) {
            emptyList()
        }

    private fun hostVisibleApplications(flags: Int): List<ApplicationInfo> =
        try {
            val instanceId = callerResolver.currentInstanceId()
            HostPackageQuery.installedApplications(flags).filter { a ->
                val name = a.packageName ?: return@filter false
                !PackageVisibilityPolicy.isContainerPackageName(name) &&
                    PackageVisibilityPolicy.isHostPackageVisible(context, instanceId, name, false)
            }
        } catch (_: Throwable) {
            emptyList()
        }

    /** 当前调用是否来自 WebView（Chromium）；容器包名查询只对它放行（映射为 guest 自己）。 */
    private fun isWebViewCaller(): Boolean = WebViewCallerDetector.isWebViewCaller()

    private fun isSystemPackage(packageName: String): Boolean {
        return packageName == "android" || packageName.startsWith("android.") ||
            packageName.startsWith("com.android.")
    }

    private fun isGuestIsolatedMethod(methodName: String): Boolean {
        return methodName == "getPackageInfo" ||
            methodName == "getApplicationInfo" ||
            methodName == "getActivityInfo" ||
            methodName == "resolveIntent" ||
            methodName == "queryIntentActivities" ||
            methodName == "getInstalledPackages" ||
            methodName == "getInstalledApplications"
    }

    private fun extractFlags(args: Array<out Any>?, startIndex: Int = 0): Int {
        if (args == null) return 0
        return args.drop(startIndex)
            .firstOrNull { it is Number }
            ?.let { (it as Number).toLong().toInt() }
            ?: 0
    }

    /**
     * IPackageManager uses ParceledListSlice on current Android releases,
     * while older releases and test doubles may expose a normal List.
     */
    private fun wrapListReturnValue(returnType: Class<*>, items: List<*>): Any {
        if (returnType.isAssignableFrom(items.javaClass) ||
            java.util.List::class.java.isAssignableFrom(returnType)
        ) {
            return items
        }

        if (returnType.name == "android.content.pm.ParceledListSlice") {
            val constructor = returnType.getConstructor(java.util.List::class.java)
            return constructor.newInstance(items)
        }

        throw IllegalStateException("Unsupported PackageManager list return type: $returnType")
    }

    private fun handleGetPackageUid(method: Method, args: Array<out Any>?): Any? {
        if (args == null || args.isEmpty()) return invokeOriginal(method, args)

        val packageName = args[0] as? String
        val container = packageName != null && PackageVisibilityPolicy.isContainerPackageName(packageName)
        if (container && !DebugFlags.isOn(DebugFlags.HIDE_HOST_PKG, true)) {
            return invokeOriginal(method, args)
        }
        if (container && !isWebViewCaller()) return -1
        val effective = if (container) {
            callerResolver.currentGuestPackageName() ?: packageName
        } else {
            packageName
        }
        val record = effective?.let { virtualPm.getRecord(it) }
        if (record != null) {
            return virtualPm.virtualUid(record.virtualApp)
        }

        return invokeOriginal(method, args)
    }

    /** guest 包的 targetSdkVersion 取自安装记录；未命中透传（AOSP 语义：-1 表示不存在）。 */
    private fun handleGetTargetSdkVersion(method: Method, args: Array<out Any>?): Any? {
        val packageName = args?.getOrNull(0) as? String
        val container = packageName != null && PackageVisibilityPolicy.isContainerPackageName(packageName)
        if (container && !DebugFlags.isOn(DebugFlags.HIDE_HOST_PKG, true)) {
            return invokeOriginal(method, args)
        }
        if (container && !isWebViewCaller()) return -1
        val effective = if (container) {
            callerResolver.currentGuestPackageName() ?: packageName
        } else {
            packageName
        }
        val record = effective?.let { virtualPm.getRecord(it) }
        if (record != null) return record.virtualApp.targetSdkVersion
        return invokeOriginal(method, args)
    }

    /** 只改写"本进程 uid"的查询（真机语义：该 uid 下含自己在内的包名）。 */
    private fun handleGetPackagesForUid(method: Method, args: Array<out Any>?): Any? {
        val uid = args?.getOrNull(0) as? Int
        if (uid == null || uid != android.os.Process.myUid()) return invokeOriginal(method, args)
        val guestPkg = callerResolver.currentGuestPackageName() ?: return invokeOriginal(method, args)
        return arrayOf(guestPkg)
    }

    private val permissionDecision by lazy { GuestPermissionDecision(context) }

    private fun handleCheckPermission(method: Method, args: Array<out Any>?): Any? {
        if (args == null || args.size < 2) return invokeOriginal(method, args)

        val permission = args[0] as? String
        val packageName = args[1] as? String
        if (permission == null) return invokeOriginal(method, args)

        val record = packageName?.let { virtualPm.getRecord(it) }
        if (record != null) {
            val app = record.virtualApp
            permissionDecision.noteUsed(app.packageName, permission)
            val d = permissionDecision.decide(
                packageName = app.packageName,
                permission = permission,
                instanceId = app.instanceId,
                declaredPermissions = app.requestedPermissions,
                overrides = app.permissionOverrides
            )
            return if (d.granted) 0 else -1
        }

        return invokeOriginal(method, args)
    }

    /**
     * Handle checkUidPermission — some framework code checks by UID instead of package name.
     * Since virtual apps run under the host UID, we intercept and return GRANTED
     * for all permission checks that could be coming from a virtual app context.
     *
     * AIDL: int checkUidPermission(String permName, int uid)
     */
    private fun handleCheckUidPermission(method: Method, args: Array<out Any>?): Any? {
        if (args == null || args.size < 2) return invokeOriginal(method, args)

        // guest 进程内的 checkUidPermission：统一走 GuestPermissionDecision
        val permission = args[0] as? String
        val checkedUid = args[1] as? Int
        if (permission == null) return invokeOriginal(method, args)
        val guestPkg = callerResolver.currentGuestPackageName() ?: return invokeOriginal(method, args)
        val record = virtualPm.getRecord(guestPkg) ?: return invokeOriginal(method, args)
        if (checkedUid != android.os.Process.myUid()) return invokeOriginal(method, args)
        val app = record.virtualApp
        permissionDecision.noteUsed(app.packageName, permission)
        val d = permissionDecision.decide(
            packageName = app.packageName,
            permission = permission,
            instanceId = app.instanceId,
            declaredPermissions = app.requestedPermissions,
            overrides = app.permissionOverrides
        )
        return if (d.granted) 0 else -1
    }

    private fun invokeOriginal(method: Method, args: Array<out Any>?): Any? {
        return if (args != null) method.invoke(original, *args)
        else method.invoke(original)
    }
}

