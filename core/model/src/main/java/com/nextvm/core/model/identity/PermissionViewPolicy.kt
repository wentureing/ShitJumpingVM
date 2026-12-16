package com.nextvm.core.model.identity

/** 权限模式常量（global.defaultMode / guest.mode）。 */
object PermissionModes {
    /**
     * 最小权限集：只授 guest **声明过且实际用到**（运行时 used 集 / 白名单）且系统定义的权限。
     * 注意：不是按 manifest 声明全授（声明但没用到的不授）；也不是未声明就授。
     */
    const val AUTO_GRANT = "auto-grant"
    /** 与宿主 app 的授权状态一致（且 guest 声明 + 用到）。 */
    const val HOST = "host"
    /** guest 未配置：跟随全局 defaultMode。 */
    const val GUEST_INHERIT = "inherit"
}

object UnknownPermissionModes {
    const val DENY = "deny"
    const val REQUESTED = "requested"
}

/** 全局权限配置（`<container files>/permissions-global.json`）。 */
data class PermissionPolicyConfig(
    val defaultMode: String = PermissionModes.AUTO_GRANT,
    val grant: Set<String> = emptySet(),
    val deny: Set<String> = emptySet(),
    val unknownPermission: String = UnknownPermissionModes.DENY
)

/** guest 权限配置（`<instance>/permissions.json`）。 */
data class GuestPermissionConfig(
    val mode: String = PermissionModes.GUEST_INHERIT,
    val grant: Set<String> = emptySet(),
    val deny: Set<String> = emptySet()
)

data class PermissionDecision(
    val granted: Boolean,
    val source: String
)

/**
 * guest 权限视图判定（纯逻辑，单一来源）。
 * 镜像文档：docs/代码镜像/core/model/identity/PermissionViewPolicy.md
 */
object PermissionViewPolicy {

    fun decide(
        permission: String,
        declaredByGuest: Boolean,
        usedByGuest: Boolean,
        hostGranted: Boolean,
        systemDefined: Boolean,
        global: PermissionPolicyConfig = PermissionPolicyConfig(),
        guest: GuestPermissionConfig = GuestPermissionConfig()
    ): PermissionDecision {
        if (permission in guest.deny) return PermissionDecision(false, "guest-deny")
        if (permission in guest.grant) return PermissionDecision(true, "guest-grant")
        if (permission in global.deny) return PermissionDecision(false, "global-deny")
        if (permission in global.grant) return PermissionDecision(true, "global-grant")
        if (!systemDefined) {
            val allow = global.unknownPermission == UnknownPermissionModes.REQUESTED &&
                declaredByGuest && usedByGuest
            return PermissionDecision(allow, "unknown-permission")
        }
        val mode = if (guest.mode == PermissionModes.GUEST_INHERIT) {
            global.defaultMode
        } else {
            guest.mode
        }
        return when (mode) {
            PermissionModes.AUTO_GRANT -> when {
                !declaredByGuest -> PermissionDecision(false, "not-declared")
                !usedByGuest -> PermissionDecision(false, "not-used")
                else -> PermissionDecision(true, "auto-grant")
            }
            PermissionModes.HOST -> when {
                !declaredByGuest -> PermissionDecision(false, "not-declared")
                !usedByGuest -> PermissionDecision(false, "not-used")
                !hostGranted -> PermissionDecision(false, "host-denied")
                else -> PermissionDecision(true, "host")
            }
            else -> PermissionDecision(false, "unknown-mode")
        }
    }
}
