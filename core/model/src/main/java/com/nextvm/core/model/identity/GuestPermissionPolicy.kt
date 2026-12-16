package com.nextvm.core.model.identity

/** guest 权限视图条目。 */
data class GuestPermissionView(
    val permission: String,
    val granted: Boolean,
    val source: String
)

/**
 * 权限视图同构决策（纯逻辑）。
 * 镜像文档：docs/代码镜像/core/model/identity/GuestPermissionPolicy.md
 */
object GuestPermissionPolicy {
    const val MODE_HOST = "host"
    const val MODE_AUTO_GRANT = "auto-grant"

    fun resolve(
        permission: String,
        hostGranted: Boolean,
        requestedByGuest: Boolean,
        mode: String = MODE_HOST
    ): GuestPermissionView {
        val (granted, source) = when (mode) {
            MODE_AUTO_GRANT -> requestedByGuest to MODE_AUTO_GRANT
            MODE_HOST -> (hostGranted && requestedByGuest) to MODE_HOST
            else -> (hostGranted && requestedByGuest) to "unknown"
        }
        return GuestPermissionView(permission, granted, source)
    }
}
