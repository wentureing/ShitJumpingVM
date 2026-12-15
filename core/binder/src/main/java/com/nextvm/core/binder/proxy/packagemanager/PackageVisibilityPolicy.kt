package com.nextvm.core.binder.proxy.packagemanager

import android.app.AppGlobals
import android.content.Context
import android.content.pm.ApplicationInfo

/**
 * 包可见性策略（S2，2026-12-15）。
 *
 * 唯一职责：判断一个「宿主包」对 guest 是否可见。
 * - 系统包 / 宿主自身包 / 白名单（PackageConfigStore） → 可见；
 * - 其余宿主用户安装包 → 隐藏（getPackageInfo 返回 null）。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/PackageVisibilityPolicy.md
 */
object PackageVisibilityPolicy {

    fun shouldExposeHostPackage(
        context: Context,
        instanceId: String?,
        packageName: String,
        hostSystemPackage: Boolean,
    ): Boolean {
        if (hostSystemPackage) return true
        if (packageName == context.packageName) return true
        return PackageConfigStore.load(context, instanceId).visibleHostPackages.contains(packageName)
    }

    /** 宿主上是否为「用户安装包（非系统）」——供跨包启动门判定；绕开代理，用宿主真实 PM。 */
    fun isHostUserInstalledPackage(packageName: String): Boolean {
        return try {
            val pm = AppGlobals.getInitialApplication()?.packageManager ?: return false
            val ai = pm.getApplicationInfo(packageName, 0)
            (ai.flags and ApplicationInfo.FLAG_SYSTEM) == 0
        } catch (_: Throwable) {
            false
        }
    }
}
