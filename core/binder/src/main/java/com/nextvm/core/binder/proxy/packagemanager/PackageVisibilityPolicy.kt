package com.nextvm.core.binder.proxy.packagemanager

import android.content.Context
import android.content.pm.ApplicationInfo

/**
 * 包可见性策略（2026-12-15 四层）：宿主全局包名 + 容器内部包名 + guest 配置。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/PackageVisibilityPolicy.md
 */
object PackageVisibilityPolicy {

    /**
     * guest 查询宿主包是否可见：
     * 系统包 / 宿主自身包 → 可见；guest hiddenHostPackages → 隐藏；
     * guest visibleHostPackages → 可见；宿主全局包名（GlobalPackageConfigStore.hostPackages）→ 可见；
     * 全局白名单 → 可见；其余隐藏。
     */
    fun isHostPackageVisible(
        context: Context,
        instanceId: String?,
        packageName: String,
        hostSystemPackage: Boolean,
    ): Boolean {
        if (hostSystemPackage) return true
        if (packageName == context.packageName) return true
        val guest = PackageConfigStore.load(context, instanceId)
        if (guest.hiddenHostPackages.contains(packageName)) return false
        if (guest.visibleHostPackages.contains(packageName)) return true
        val global = GlobalPackageConfigStore.load(context)
        return global.hostPackages.contains(packageName) ||
            global.globalWhitelist.contains(packageName)
    }

    /** 兼容旧名（getPackageInfo 等调用方）。 */
    fun shouldExposeHostPackage(
        context: Context,
        instanceId: String?,
        packageName: String,
        hostSystemPackage: Boolean,
    ): Boolean = isHostPackageVisible(context, instanceId, packageName, hostSystemPackage)

    /** 容器内部包（虚拟包）默认全部可见；guest 可逐个隐藏。 */
    fun isVirtualPackageVisible(context: Context, instanceId: String?, packageName: String): Boolean {
        return !PackageConfigStore.load(context, instanceId).hiddenVirtualPackages.contains(packageName)
    }

    /**
     * 跨容器（真实宿主应用）调用是否允许：
     * guest hiddenHostPackages → 否；guest visibleHostPackages → 是；
     * 全局白名单（如 webview）→ 是（但不得超过 guest 配置的隐藏）。
     */
    fun isHostCallAllowed(context: Context, instanceId: String?, packageName: String): Boolean {
        val guest = PackageConfigStore.load(context, instanceId)
        if (guest.hiddenHostPackages.contains(packageName)) return false
        if (guest.visibleHostPackages.contains(packageName)) return true
        return GlobalPackageConfigStore.load(context).globalWhitelist.contains(packageName)
    }

    /** 宿主上是否为「用户安装包（非系统）」——供跨包启动门判定；用宿主真实 PM（HostPackageQuery）。 */
    fun isHostUserInstalledPackage(packageName: String): Boolean {
        val ai = HostPackageQuery.applicationInfo(packageName) ?: return false
        return (ai.flags and ApplicationInfo.FLAG_SYSTEM) == 0
    }
}
