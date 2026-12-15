package com.nextvm.core.binder.proxy.packagemanager

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import com.nextvm.core.model.GmsServiceRouter
import timber.log.Timber

/**
 * GMS 包（Play 服务 / gsf / Play 商店）的特例回复策略。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/GmsPackagePolicy.md
 */
class GmsPackagePolicy {

    @Volatile private var router: GmsServiceRouter? = null

    /** 防止合成时回调 context.packageManager 再次进入代理。 */
    private val lookupInProgress = ThreadLocal<Boolean>()

    fun attach(router: GmsServiceRouter) {
        this.router = router
        Timber.tag(TAG).i("GMS router connected to PackageManagerProxy")
    }

    fun isGmsPackage(packageName: String?): Boolean =
        packageName != null && router?.isGmsPackage(packageName) == true

    /** guest 进程 getPackageInfo(gms)：先真实 PM，缺失时合成；两者都没有返回 null。 */
    fun packageInfoForGuest(packageName: String, callOriginal: () -> PackageInfo?): PackageInfo? {
        val r = router ?: return null
        if (lookupInProgress.get() == true) return null
        try {
            val real = callOriginal()
            if (real != null) return real
        } catch (_: Exception) {
            // Fall through to the synthesized record.
        }
        lookupInProgress.set(true)
        return try {
            r.synthesizeGmsPackageInfo(packageName)?.also {
                Timber.tag(TAG).d(
                    "Returning synthesized GMS PackageInfo for $packageName (v=${it.versionName})"
                )
            }
        } finally {
            lookupInProgress.set(false)
        }
    }

    /** 非 guest 分支：GMS 包先真实 PM，缺失时再合成；非 GMS / 无 router / 重入时返回 null。 */
    fun packageInfoForHost(packageName: String?, callOriginal: () -> PackageInfo?): PackageInfo? {
        val r = router ?: return null
        if (packageName == null || !r.isGmsPackage(packageName) || lookupInProgress.get() == true) {
            return null
        }
        try {
            val real = callOriginal()
            if (real != null) return real
        } catch (_: Exception) {
            // Fall through to the synthesized record.
        }
        lookupInProgress.set(true)
        return try {
            r.synthesizeGmsPackageInfo(packageName)?.also {
                Timber.tag(TAG).d(
                    "Returning synthesized GMS PackageInfo for $packageName (v=${it.versionName})"
                )
            }
        } finally {
            lookupInProgress.set(false)
        }
    }

    /** getApplicationInfo 的 GMS 分支：合成 PackageInfo 带 applicationInfo 时返回它。 */
    fun applicationInfo(packageName: String?): ApplicationInfo? {
        val r = router ?: return null
        if (packageName == null || !r.isGmsPackage(packageName)) return null
        return r.synthesizeGmsPackageInfo(packageName)?.applicationInfo
    }

    companion object {
        private const val TAG = "PMProxy"
    }
}
