package com.nextvm.core.binder.proxy.packagemanager

/**
 * 包 gids 骨架（2026-12-17，D4）：guest 的 getPackageGids 现在返回空数组（Gaia: [3002,3003,3001]）。
 * 目标：按 manifest 声明的权限推出 gids（如 INTERNET→3003、ACCESS_NETWORK_STATE→3002、ACCESS_WIFI_STATE→3001）。
 * 骨架：占位，未接线。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/PackageGidsPolicy.md
 */
object PackageGidsPolicy {

    /** TODO(2026-12-17): 由 requestedPermissions 推 gids；当前占位返回 null（未实现）。 */
    fun gidsFor(requestedPermissions: Array<String>?): IntArray? = null
}
