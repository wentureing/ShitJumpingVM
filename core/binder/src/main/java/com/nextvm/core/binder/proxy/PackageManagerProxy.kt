package com.nextvm.core.binder.proxy

import android.content.Context
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ApplicationInfo
import android.content.pm.ActivityInfo
import android.content.pm.ProviderInfo
import android.content.pm.ServiceInfo
import com.nextvm.core.apk.ApkManifestExtractor
import com.nextvm.core.binder.VirtualCallerResolver
import com.nextvm.core.model.GmsServiceRouter
import com.nextvm.core.model.VirtualApp
import com.nextvm.core.model.VirtualConstants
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

    companion object {
        private const val TAG = "PMProxy"
        @Suppress("UnusedPrivateProperty")
        // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
        private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"

        // PmTrace (v31): record-only tracing of every PM call a guest
        // process makes — method, key arg, flags, and a result summary.
        // Exists to find the synchronous PM query whose answer in the
        // sandbox stalls the guest's init pipeline (splash hang).
        private const val TRACE_MAX = 400
        private val traceCount = java.util.concurrent.atomic.AtomicInteger(0)
        private val WV_PACKAGES = setOf(
            "com.google.android.webview",
            "com.android.webview",
            "com.google.android.gms"
        )
    }

    // Virtual app registry
    @Suppress("UnusedPrivateProperty")
    // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
    private val virtualApps = mutableMapOf<String, VirtualApp>()

    // Cached PackageInfo for virtual apps
    private val packageInfoCache = mutableMapOf<String, PackageInfo>()

    // GMS service router — provides synthesized GMS PackageInfo
    @Volatile
    private var gmsRouter: GmsServiceRouter? = null

    // Re-entrancy guard: prevents StackOverflow when synthesizeGmsPackageInfo calls
    // context.packageManager.getPackageInfo() which loops back into this proxy.
    private val gmsLookupInProgress = ThreadLocal<Boolean>()

    /**
     * Set the GMS service router. Enables returning synthesized
     * PackageInfo for GMS packages (com.google.android.gms, etc.)
     * when guest apps query them via getPackageInfo().
     */
    fun setGmsRouter(router: GmsServiceRouter) {
        gmsRouter = router
        Timber.tag(TAG).i("GMS router connected to PackageManagerProxy")
    }

    fun registerApp(app: VirtualApp) {
        // Package data is registered by VirtualEngine in VirtualPackageManagerService.
        // Keep this callback for BinderProxyManager compatibility, but do not
        // maintain a second PackageInfo registry here.
        Timber.tag(TAG).d("Binder registration observed for ${app.packageName}")
    }

    fun unregisterApp(packageName: String) {
        Timber.tag(TAG).d("Binder unregistration observed for $packageName")
    }

    /**
     * Get theme resource ID for a specific activity.
     * Returns activity-specific theme if set, falls back to application theme.
     */
    fun getActivityTheme(packageName: String, activityName: String): Int {
        val pkgInfo = virtualPm.getPackageInfo(
            packageName,
            PackageManager.GET_ACTIVITIES or PackageManager.GET_META_DATA
        ) ?: return 0
        val ai = pkgInfo.activities?.firstOrNull { it.name == activityName }
        if (ai != null && ai.theme != 0) return ai.theme
        return pkgInfo.applicationInfo?.theme ?: 0
    }

    override fun invoke(proxy: Any, method: Method, args: Array<out Any>?): Any? {
        // PmTrace (v31): wrap the real dispatch; record-only, never
        // alters arguments, results, or exception behavior.
        val traced = try {
            callerResolver.isGuestProcess()
        } catch (_: Exception) {
            false
        }
        if (traced) tracePmCall(method.name, args, null, -1, null)
        return try {
            val result = invokeDispatch(proxy, method, args)
            if (traced) tracePmCall(method.name, args, result, 0, null)
            result
        } catch (e: Exception) {
            if (traced) tracePmCall(method.name, args, null, 0, e)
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
                Timber.tag(TAG).w("PM SecurityException swallowed for $methodName: ${cause.message}")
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

    /**
     * v149: legacy GET_SIGNATURES fallback. Disk-registered virtual
     * records (registerPackageFromDisk) carry no signingInfo, so the
     * data-layer fill in VirtualPackageManagerService leaves signatures
     * null for them. Parse the sandbox APK directly (same bytes as the
     * real APK, so same signatures) — the same extraction parseApkDirect
     * already uses. getPackageArchiveInfo is not intercepted by this
     * proxy, so there is no re-entrancy loop.
     */
    @Suppress("DEPRECATION")
    private fun fillLegacySignatures(info: PackageInfo, flags: Int) {
        if (flags and PackageManager.GET_SIGNATURES == 0) return
        if (info.signatures != null) return
        val apkPath = info.applicationInfo?.sourceDir ?: return
        try {
            val archive = context.packageManager.getPackageArchiveInfo(
                apkPath, PackageManager.GET_SIGNATURES
            )
            val sigs = archive?.signatures
            if (sigs != null) {
                info.signatures = sigs
                Timber.tag(TAG).d(
                    "fillLegacySignatures: filled ${sigs.size} signatures from APK"
                )
            }
        } catch (e: Exception) {
            Timber.tag(TAG).w("fillLegacySignatures failed: ${e.message}")
        }
    }

    private fun handleGetPackageInfo(method: Method, args: Array<out Any>?): Any? {
        if (args == null || args.isEmpty()) return invokeOriginal(method, args)

        val packageName = args[0] as? String
        val flags = extractFlags(args, 1)

        // The virtual service is the source of truth for Guest package data.
        if (packageName != null && virtualPm.isVirtualPackage(packageName)) {
            val info = virtualPm.getPackageInfo(packageName, flags)
            if (info != null) fillLegacySignatures(info, flags)
            Timber.tag(TAG).d("Returning virtual PackageInfo for $packageName")
            return info
        }

        // Do not expose arbitrary main-profile packages to Guest code. System
        // packages are still allowed because Android libraries commonly query
        // them directly, while user-installed host packages remain hidden.
        if (callerResolver.isGuestProcess() && packageName != null) {
            if (isGmsPackage(packageName)) {
                return getGmsPackageInfo(method, args, packageName)
            }
            val realInfo = invokeOriginal(method, args) as? PackageInfo
            // 2026-12-15：每 guest 的可见宿主包白名单（<guest files>/package-config.json，容器生成、可改）
            val inWhitelist = packageName != null &&
                packageWhitelist(context, callerResolver.currentInstanceId()).contains(packageName)
            return if (realInfo?.applicationInfo?.flags?.and(ApplicationInfo.FLAG_SYSTEM) != 0 ||
                packageName == context.packageName ||
                inWhitelist
            ) {
                realInfo
            } else {
                Timber.tag(TAG).d("Hiding host PackageInfo from Guest: $packageName")
                null
            }
        }

        // Check GMS packages — pass through to real PM first (preserves caller's flags
        // like GET_SIGNING_CERTIFICATES needed by GoogleSignatureVerifier), fall back to
        // synthesis only when GMS isn't installed on the host device.
        val router = gmsRouter
        if (packageName != null && router != null && router.isGmsPackage(packageName)
                && gmsLookupInProgress.get() != true) {
            // Try real PM first — preserves caller's flags
            try {
                val realInfo = invokeOriginal(method, args)
                if (realInfo != null) return realInfo
            } catch (_: Exception) {}

            // GMS not installed on host — synthesize
            gmsLookupInProgress.set(true)
            try {
                val gmsInfo = router.synthesizeGmsPackageInfo(packageName)
                if (gmsInfo != null) {
                    Timber.tag(TAG).d("Returning synthesized GMS PackageInfo for $packageName (v=${gmsInfo.versionName})")
                    return gmsInfo
                }
            } finally {
                gmsLookupInProgress.set(false)
            }
        }

        return invokeOriginal(method, args)
    }

    private fun handleGetApplicationInfo(method: Method, args: Array<out Any>?): Any? {
        if (args == null || args.isEmpty()) return invokeOriginal(method, args)

        val packageName = args[0] as? String
        val flags = extractFlags(args, 1)
        if (packageName != null && virtualPm.isVirtualPackage(packageName)) {
            val appInfo = virtualPm.getApplicationInfo(packageName, flags)
            Timber.tag(TAG).d("Returning virtual ApplicationInfo for $packageName")
            return appInfo
        }

        // GMS packages — return applicationInfo from synthesized PackageInfo
        val router = gmsRouter
        if (packageName != null && router != null && router.isGmsPackage(packageName)) {
            val gmsInfo = router.synthesizeGmsPackageInfo(packageName)
            if (gmsInfo?.applicationInfo != null) {
                Timber.tag(TAG).d("Returning synthesized GMS ApplicationInfo for $packageName")
                return gmsInfo.applicationInfo
            }
        }

        if (callerResolver.isGuestProcess() && packageName != null) {
            val realInfo = invokeOriginal(method, args) as? ApplicationInfo
            return if (realInfo?.flags?.and(ApplicationInfo.FLAG_SYSTEM) != 0 ||
                packageName == context.packageName
            ) {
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
            packageName == context.packageName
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
            return virtualPm.getActivityInfo(component, extractFlags(args, 1))
        }
        if (callerResolver.isGuestProcess() && component != null &&
            !isSystemPackage(component.packageName) && component.packageName != context.packageName
        ) {
            return null
        }
        return invokeOriginal(method, args)
    }

    private fun handleResolveIntent(method: Method, args: Array<out Any>?): Any? {
        val intent = args?.firstOrNull { it is Intent } as? Intent
        if (callerResolver.isGuestProcess()) {
            return intent?.let { virtualPm.resolveActivity(it) }
        }
        return invokeOriginal(method, args)
    }

    private fun handleQueryIntentActivities(method: Method, args: Array<out Any>?): Any? {
        val intent = args?.firstOrNull { it is Intent } as? Intent
        if (callerResolver.isGuestProcess()) {
            val results = intent?.let { virtualPm.queryIntentActivities(it) } ?: emptyList()
            Timber.tag(TAG).d(
                "Guest queryIntentActivities(${intent?.action}, ${intent?.component}) -> " +
                    results.mapNotNull { it.activityInfo?.packageName }
            )
            return wrapListReturnValue(method.returnType, results)
        }
        return invokeOriginal(method, args)
    }

    private fun handleGetInstalledPackages(method: Method, args: Array<out Any>?): Any? {
        if (callerResolver.isGuestProcess()) {
            val packages = virtualPm.getInstalledPackages(extractFlags(args))
            Timber.tag(TAG).d(
                "Guest getInstalledPackages -> ${packages.mapNotNull { it.packageName }}"
            )
            return wrapListReturnValue(method.returnType, packages)
        }
        return invokeOriginal(method, args)
    }

    private fun handleGetInstalledApplications(method: Method, args: Array<out Any>?): Any? {
        if (callerResolver.isGuestProcess()) {
            val applications = virtualPm.getInstalledApplications(extractFlags(args))
            Timber.tag(TAG).d(
                "Guest getInstalledApplications -> ${applications.map { it.packageName }}"
            )
            return wrapListReturnValue(method.returnType, applications)
        }
        return invokeOriginal(method, args)
    }

    private fun isGmsPackage(packageName: String): Boolean {
        return gmsRouter?.isGmsPackage(packageName) == true
    }

    private fun getGmsPackageInfo(
        method: Method,
        args: Array<out Any>,
        packageName: String
    ): Any? {
        val router = gmsRouter ?: return null
        if (gmsLookupInProgress.get() == true) return null

        try {
            val realInfo = invokeOriginal(method, args)
            if (realInfo != null) return realInfo
        } catch (_: Exception) {
            // Fall through to the synthesized GMS record.
        }

        gmsLookupInProgress.set(true)
        return try {
            router.synthesizeGmsPackageInfo(packageName)?.also {
                Timber.tag(TAG).d(
                    "Returning synthesized GMS PackageInfo for $packageName (v=${it.versionName})"
                )
            }
        } finally {
            gmsLookupInProgress.set(false)
        }
    }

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
        val record = packageName?.let { virtualPm.getRecord(it) }
        if (record != null) {
            // Return a virtual UID based on process slot
            val app = record.virtualApp
            val virtualUid = 10000 + app.processSlot + 1000 // Offset to avoid conflicts
            return virtualUid
        }

        return invokeOriginal(method, args)
    }

    /** guest 包的 targetSdkVersion 取自安装记录；未命中透传（AOSP 语义：-1 表示不存在）。 */
    private fun handleGetTargetSdkVersion(method: Method, args: Array<out Any>?): Any? {
        val packageName = args?.getOrNull(0) as? String
        val record = packageName?.let { virtualPm.getRecord(it) }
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

    private fun handleCheckPermission(method: Method, args: Array<out Any>?): Any? {        if (args == null || args.size < 2) return invokeOriginal(method, args)

        val permission = args[0] as? String
        val packageName = args[1] as? String

        val record = packageName?.let { virtualPm.getRecord(it) }
        if (record != null) {
            val app = record.virtualApp
            // Check against virtual permission overrides (allow explicit deny)
            val override = app.permissionOverrides[permission]
            if (override != null) {
                return if (override) 0 else -1 // PERMISSION_GRANTED or PERMISSION_DENIED
            }
            // Auto-grant ALL permissions to virtual apps
            return 0 // PackageManager.PERMISSION_GRANTED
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

        // If any virtual app is registered, grant permissions for the host UID
        // because all virtual apps run under the host app's UID
        if (virtualPm.getAllPackageNames().isNotEmpty()) {
            val hostUid = android.os.Process.myUid()
            val checkedUid = args[1] as? Int
            if (checkedUid == hostUid) {
                return 0 // PackageManager.PERMISSION_GRANTED
            }
        }

        return invokeOriginal(method, args)
    }

    /**
     * Parse APK manifest directly using AssetManager to build PackageInfo cache.
     * This bypasses PackageParser2 which triggers AconfigFlags static init
     * that crashes on devices missing /vendor/etc/aconfig_flags.pb.
     */
    /**
     * 从 APK 重建 [PackageInfo] 并缓存。
     *
     * 解析交给 `core:apk` 的 [ApkManifestExtractor]（与 UI 列表用同一份实现）；
     * 这里只做 PM 侧的事：构造 Android 对象、补签名、写缓存。
     *
     * 上游实现；2026-09-26（7247831）起没有调用者（改走 VirtualPackageManagerService）。
     * 保留作为「从 APK 重建 packageInfo」的兜底路径 —— 它填的字段比
     * fillLegacySignatures 宽（activities/services/providers/permissions/version*）。
     */
    @Suppress("UnusedPrivateMember")
    // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
    private fun parseApkDirect(app: VirtualApp) {
        try {
            val extract = ApkManifestExtractor.extract(app.apkPath) ?: run {
                Timber.tag(TAG).w("parseApkDirect: extract returned null for ${app.packageName}")
                return
            }

            val info = PackageInfo()
            info.packageName = extract.packageName
            info.versionName = extract.versionName
            @Suppress("DEPRECATION")
            info.versionCode = extract.versionCode.toInt()

            val dataDir = "${context.filesDir}/${VirtualConstants.VIRTUAL_DIR}/" +
                    "${VirtualConstants.VIRTUAL_DATA_DIR}/${app.instanceId}"
            val appInfo = ApplicationInfo().apply {
                packageName = extract.packageName
                sourceDir = app.apkPath
                publicSourceDir = app.apkPath
                this.dataDir = dataDir
                nativeLibraryDir = "$dataDir/lib"
                enabled = true
                flags = ApplicationInfo.FLAG_INSTALLED
                theme = extract.appThemeResId
            }
            info.applicationInfo = appInfo

            info.activities = extract.activities.mapTo(mutableListOf()) { c ->
                ActivityInfo().apply {
                    name = c.name
                    packageName = extract.packageName
                    theme = c.theme
                    applicationInfo = appInfo
                }
            }.toTypedArray()
            info.services = extract.services.mapTo(mutableListOf()) { c ->
                ServiceInfo().apply {
                    name = c.name
                    packageName = extract.packageName
                }
            }.toTypedArray()
            info.providers = extract.providers.mapTo(mutableListOf()) { c ->
                ProviderInfo().apply {
                    name = c.name
                    packageName = extract.packageName
                    authority = c.authority
                }
            }.toTypedArray()
            info.requestedPermissions = extract.permissions.toTypedArray()

            extractSignatures(app.apkPath, extract.packageName, info)

            packageInfoCache[extract.packageName] = info
            Timber.tag(TAG).d(
                "parseApkDirect: cached PackageInfo for ${extract.packageName} " +
                        "(${extract.activities.size} activities, ${extract.services.size} services)"
            )
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "parseApkDirect failed for ${app.packageName}")
        }
    }

    /**
     * 从 APK 提取签名证书填进 [info]（GMS/Firebase 需要指纹校验）。
     * 先 `GET_SIGNING_CERTIFICATES`，失败回落废弃的 `GET_SIGNATURES`；两者都失败只记日志。
     */
    @Suppress("DEPRECATION")
    private fun extractSignatures(apkPath: String, packageName: String, info: PackageInfo) {
        try {
            val archive = context.packageManager.getPackageArchiveInfo(
                apkPath,
                PackageManager.GET_SIGNING_CERTIFICATES
            )
            if (archive?.signingInfo != null) {
                info.signingInfo = archive.signingInfo
                Timber.tag(TAG).d("parseApkDirect: extracted signingInfo for %s", packageName)
                return
            }
            val legacy = context.packageManager.getPackageArchiveInfo(
                apkPath,
                PackageManager.GET_SIGNATURES
            )
            if (legacy?.signatures != null) {
                info.signatures = legacy.signatures
                Timber.tag(TAG).d("parseApkDirect: extracted legacy signatures for %s", packageName)
            }
        } catch (e: Exception) {
            Timber.tag(TAG).w("Could not extract signing info for %s: %s", packageName, e.message)
        }
    }

    @Suppress("UnusedPrivateMember")
    // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
    private fun buildApplicationInfo(app: VirtualApp): ApplicationInfo {
        return ApplicationInfo().apply {
            packageName = app.packageName
            sourceDir = app.apkPath
            publicSourceDir = app.apkPath
            dataDir = "${context.filesDir}/${VirtualConstants.VIRTUAL_DIR}/${VirtualConstants.VIRTUAL_DATA_DIR}/${app.instanceId}"
            nativeLibraryDir = "$dataDir/lib"
            enabled = true
            flags = ApplicationInfo.FLAG_INSTALLED or ApplicationInfo.FLAG_HAS_CODE

            // Include meta-data from the guest APK so GMS/SDKs can read their
            // <meta-data> tags (com.google.android.gms.version, etc.)
            try {
                val pm = context.packageManager
                val pkgInfo = pm.getPackageArchiveInfo(
                    app.apkPath,
                    android.content.pm.PackageManager.GET_META_DATA
                )
                pkgInfo?.applicationInfo?.let { it2 ->
                    it2.sourceDir = app.apkPath
                    it2.publicSourceDir = app.apkPath
                }
                val bundle = pkgInfo?.applicationInfo?.metaData ?: android.os.Bundle()

                // Inject GMS version if not present — many SDKs crash without this
                if (!bundle.containsKey("com.google.android.gms.version")) {
                    bundle.putInt("com.google.android.gms.version", 243431006)
                }

                this.metaData = bundle
            } catch (e: Exception) {
                Timber.tag(TAG).w("Failed to parse metaData from APK: ${app.apkPath}")
                this.metaData = android.os.Bundle().apply {
                    putInt("com.google.android.gms.version", 243431006)
                }
            }

            // v135 path fidelity (CM-gated experiment): report
            // stock-install paths. I/O on these is redirected by
            // v135-pathfidelity rules registered at guest bind.
            if (VirtualConstants.isPathFidelityGuest(app.packageName)) {
                dataDir = VirtualConstants.syntheticDataDir(app.packageName)
                // 加密存储目录同样会暴露沙箱，跟 dataDir 一起合成（真机两者常常相同）
                deviceProtectedDataDir = dataDir
                // credentialProtectedDataDir 在 android-35 SDK 里不是 public（编译报
                // Unresolved reference），只能反射设置；设不上就跳过 —— 该字段用得很少。
                runCatching {
                    ApplicationInfo::class.java
                        .getDeclaredField("credentialProtectedDataDir")
                        .apply { isAccessible = true }
                        .set(this, dataDir)
                }
                nativeLibraryDir = VirtualConstants.syntheticLibDir(app.packageName)
                val synthApk = VirtualConstants.syntheticApkPath(app.packageName)
                sourceDir = synthApk
                publicSourceDir = synthApk
            }
        }
    }

    // ==================== PmTrace (v31) ====================

    private fun tracePmCall(
        methodName: String,
        args: Array<out Any>?,
        result: Any?,
        phase: Int,
        error: Exception?
    ) {
        try {
            val n = traceCount.incrementAndGet()
            if (n > TRACE_MAX) return
            val sb = StringBuilder()
            // WV> marks queries about WebView/GMS packages — the prime
            // suspects for a silently-missing init dependency.
            val pkgArg = args?.firstOrNull { it is String } as? String
                ?: (args?.firstOrNull { it is ComponentName } as? ComponentName)?.packageName
            if (pkgArg != null && pkgArg in WV_PACKAGES || methodName.contains("WebView")) {
                sb.append("WV> ")
            }
            sb.append(if (phase < 0) ">> " else "<< ").append(methodName)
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
                if (phase < 0) {
                    val flags = extractFlags(args, 1)
                    if (flags != 0) sb.append(" flags=0x").append(flags.toString(16))
                }
            }
            if (phase >= 0) {
                sb.append(" -> ")
                if (error != null) {
                    sb.append('!').append(error.javaClass.simpleName)
                        .append(": ").append(error.message)
                } else {
                    sb.append(summarizePmResult(result))
                }
            }
            Timber.tag("PmTrace").i(sb.toString())
        } catch (_: Exception) {
            // Tracing must never break the proxied call.
        }
    }

    private fun summarizePmResult(result: Any?): String {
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

    private fun invokeOriginal(method: Method, args: Array<out Any>?): Any? {
        return if (args != null) method.invoke(original, *args)
        else method.invoke(original)
    }
}

// 2026-12-15：每 guest 的可见宿主包白名单（容器侧生成、可修改）。
// 文件：<container files>/virtual/data/<instanceId>/files/package-config.json
//   { "visibleHostPackages": ["com.tencent.mm"], "hostPackages": [...] }
// visibleHostPackages 默认空（严格隐藏）；hostPackages 为容器用自身可见信息生成的宿主包快照，仅供用户参考/挑选。
private object PackageConfigCache {
    @Volatile var path: String? = null
    @Volatile var mtime: Long = -1L
    @Volatile var stamp: Long = -1L
    @Volatile var whitelist: Set<String> = emptySet()
    @Volatile var generating: Boolean = false
}

private fun packageWhitelist(context: android.content.Context, instanceId: String?): Set<String> {
    if (instanceId.isNullOrEmpty()) return emptySet()
    return try {
        val dir = java.io.File(java.io.File(context.filesDir, "virtual/data/$instanceId"), "files")
        val f = java.io.File(dir, "package-config.json")
        val now = System.currentTimeMillis()
        // 缓存：同一路径 1s 内不重复读盘（getPackageInfo 是热查询）
        if (PackageConfigCache.path == f.absolutePath && now - PackageConfigCache.stamp < 1000L) {
            return PackageConfigCache.whitelist
        }
        if (!f.exists()) {
            dir.mkdirs()
            // 生成模板：用宿主真实 PM（绕过代理，避免代理内再查询）；失败则只写空模板
            val pkgs: List<String> = try {
                android.app.AppGlobals.getInitialApplication()?.packageManager
                    ?.getInstalledApplications(0)?.map { it.packageName }?.sorted()
                    ?: emptyList()
            } catch (_: Throwable) { emptyList() }
            val json = org.json.JSONObject()
                .put("visibleHostPackages", org.json.JSONArray())
                .put("hostPackages", org.json.JSONArray(pkgs))
            f.writeText(json.toString(2))
            PackageConfigCache.path = f.absolutePath
            PackageConfigCache.mtime = f.lastModified()
            PackageConfigCache.stamp = now
            PackageConfigCache.whitelist = emptySet()
            return emptySet()
        }
        val mt = f.lastModified()
        if (PackageConfigCache.path == f.absolutePath && PackageConfigCache.mtime == mt) {
            PackageConfigCache.stamp = now
            return PackageConfigCache.whitelist
        }
        val j = org.json.JSONObject(f.readText())
        val a = j.optJSONArray("visibleHostPackages")
        val out = HashSet<String>()
        if (a != null) for (i in 0 until a.length()) out.add(a.optString(i))
        PackageConfigCache.path = f.absolutePath
        PackageConfigCache.mtime = mt
        PackageConfigCache.stamp = now
        PackageConfigCache.whitelist = out
        out
    } catch (_: Throwable) {
        emptySet()
    }
}
