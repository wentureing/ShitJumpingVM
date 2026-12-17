package com.nextvm.core.binder.proxy.packagemanager

import android.content.ComponentName
import android.content.Context
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ProviderInfo
import android.content.pm.ServiceInfo
import com.nextvm.core.apk.ApkManifestExtractor
import com.nextvm.core.binder.proxy.identity.GuestPermissionDecision
import com.nextvm.core.model.VirtualApp
import com.nextvm.core.model.VirtualConstants
import com.nextvm.core.systemserviceproxy.packagemanager.VirtualPackageManagerService
import timber.log.Timber
import java.io.File

/**
 * 虚拟包的 PackageInfo / ApplicationInfo / ActivityInfo 组装与签名补齐。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/PackageInfoFactory.md
 */
class PackageInfoFactory(
    private val context: Context,
    private val virtualPm: VirtualPackageManagerService,
) {
    @Suppress("UnusedPrivateProperty")
    // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
    private val packageInfoCache = mutableMapOf<String, PackageInfo>()

    private val permissionDecision by lazy { GuestPermissionDecision(context) }

    fun virtualPackageInfo(packageName: String, flags: Int): PackageInfo? {
        val info = virtualPm.getPackageInfo(packageName, flags)
        if (info != null) {
            fillLegacySignatures(info, flags)
            fillSigningInfo(info, flags)
            fillPermissionFlags(info, packageName, flags)
        }
        return info
    }

    /**
     * 2026-12-17：GET_SIGNING_CERTIFICATES 时用系统归档解析补 signingInfo（方案 B）。
     * 自造 SigningInfo（反射 hidden SigningDetails）暂不实现：non-SDK 限制 + 轮换/多签语义还原不了。
     */
    private fun fillSigningInfo(info: PackageInfo, flags: Int) {
        if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.P) return
        if (flags and PackageManager.GET_SIGNING_CERTIFICATES == 0) return
        if (info.signingInfo != null) return
        val packageName = info.packageName
        val apkPath = virtualPm.getRecord(packageName)?.virtualApp?.apkPath
            ?: info.applicationInfo?.sourceDir
            ?: return
        try {
            val archive = context.packageManager.getPackageArchiveInfo(
                apkPath, PackageManager.GET_SIGNING_CERTIFICATES
            )
            val si = archive?.signingInfo
            if (si != null) {
                info.signingInfo = si
                Timber.tag(TAG).d("fillSigningInfo: archive signingInfo ($apkPath)")
            } else {
                Timber.tag(TAG).w("fillSigningInfo: archive/signingInfo null ($apkPath)")
            }
        } catch (e: Exception) {
            Timber.tag(TAG).w("fillSigningInfo failed ($apkPath): ${e.message}")
        }
    }

    /** 按 guest 权限视图（declared && used）填 `requestedPermissionsFlags`（GET_PERMISSIONS 时）。 */
    private fun fillPermissionFlags(info: PackageInfo, packageName: String, flags: Int) {
        if (flags and PackageManager.GET_PERMISSIONS == 0) return
        val req = info.requestedPermissions ?: return
        val app = virtualPm.getRecord(packageName)?.virtualApp ?: return
        val out = IntArray(req.size)
        for (i in req.indices) {
            val perm = req[i] ?: continue
            val d = permissionDecision.decide(
                packageName = app.packageName,
                permission = perm,
                instanceId = app.instanceId,
                declaredPermissions = app.requestedPermissions,
                overrides = app.permissionOverrides
            )
            out[i] = REQUESTED_PERMISSION_REQUIRED or
                (if (d.granted) PackageInfo.REQUESTED_PERMISSION_GRANTED else 0)
        }
        info.requestedPermissionsFlags = out
    }

    fun virtualApplicationInfo(packageName: String, flags: Int): ApplicationInfo? =
        virtualPm.getApplicationInfo(packageName, flags)

    fun virtualActivityInfo(component: ComponentName, flags: Int): ActivityInfo? =
        virtualPm.getActivityInfo(component, flags)

    /** activity 主题：优先 activity.theme，其次 application.theme，找不到 0。 */
    fun activityTheme(packageName: String, activityName: String): Int {
        val pkgInfo = virtualPm.getPackageInfo(
            packageName,
            PackageManager.GET_ACTIVITIES or PackageManager.GET_META_DATA
        )
        return selectActivityTheme(pkgInfo, activityName)
    }

    /** v149：旧式 GET_SIGNATURES 兜底（盘上注册的虚拟包无 signingInfo）。 */
    @Suppress("DEPRECATION")
    private fun fillLegacySignatures(info: PackageInfo, flags: Int) {
        if (flags and PackageManager.GET_SIGNATURES == 0) return
        if (info.signatures != null) return
        val packageName = info.packageName
        val apkPath = virtualPm.getRecord(packageName)?.virtualApp?.apkPath
            ?: info.applicationInfo?.sourceDir
            ?: return
        try {
            val archive = context.packageManager.getPackageArchiveInfo(
                apkPath, PackageManager.GET_SIGNATURES
            )
            val sigs = archive?.signatures
            if (sigs != null) {
                info.signatures = sigs
                Timber.tag(TAG).d(
                    "fillLegacySignatures: filled ${sigs.size} signatures from APK ($apkPath)"
                )
            } else {
                val certs = ApkSigningBlock.certificates(File(apkPath))
                if (certs.isNotEmpty()) {
                    info.signatures = certs.map { android.content.pm.Signature(it) }.toTypedArray()
                    Timber.tag(TAG).d(
                        "fillLegacySignatures: parsed ${certs.size} cert(s) from signing block ($apkPath)"
                    )
                } else {
                    Timber.tag(TAG).w("fillLegacySignatures: archive/signatures null ($apkPath)")
                }
            }
        } catch (e: Exception) {
            Timber.tag(TAG).w("fillLegacySignatures failed ($apkPath): ${e.message}")
        }
    }

    /** 从 APK 重建 PackageInfo 并缓存（兜底路径，2026-09-26 起无调用者）。 */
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

    /** 从 APK 提取签名证书（先 GET_SIGNING_CERTIFICATES，回落 GET_SIGNATURES）。 */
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

    companion object {
        private const val TAG = "PMProxy"

        /** AOSP `PackageInfo.REQUESTED_PERMISSION_REQUIRED`（@hide，公开 SDK 无；值 = 2）。 */
        private const val REQUESTED_PERMISSION_REQUIRED = 2

        internal fun selectActivityTheme(pkgInfo: PackageInfo?, activityName: String): Int {
            if (pkgInfo == null) return 0
            val ai = pkgInfo.activities?.firstOrNull { it.name == activityName }
            if (ai != null && ai.theme != 0) return ai.theme
            return pkgInfo.applicationInfo?.theme ?: 0
        }
    }
}
