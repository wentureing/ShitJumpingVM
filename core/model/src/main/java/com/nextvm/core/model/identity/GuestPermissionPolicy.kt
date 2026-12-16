package com.nextvm.core.model.identity

/** guest 权限视图条目（骨架）。 */
data class GuestPermissionView(
    val permission: String,
    val granted: Boolean,
    val source: String
)

/** 权限视图同构决策（骨架，镜像文档：docs/代码镜像/core/model/identity/GuestPermissionPolicy.md） */
object GuestPermissionPolicy {
    const val MODE_HOST = "host"
    const val MODE_AUTO_GRANT = "auto-grant"

    fun resolve(
        permission: String,
        hostGranted: Boolean,
        requestedByGuest: Boolean,
        mode: String = MODE_HOST
    ): GuestPermissionView = TODO("权限视图同构实现")
}
