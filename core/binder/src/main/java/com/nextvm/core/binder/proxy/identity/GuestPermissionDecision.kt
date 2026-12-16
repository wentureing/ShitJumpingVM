package com.nextvm.core.binder.proxy.identity

import android.content.Context
import com.nextvm.core.model.VirtualConstants
import com.nextvm.core.model.identity.GuestPermissionConfig
import com.nextvm.core.model.identity.PermissionDecision
import com.nextvm.core.model.identity.PermissionPolicyConfig
import com.nextvm.core.model.identity.PermissionViewPolicy
import java.io.File

/**
 * 权限视图接线（单一决策入口）：配置（全局/guest/used）+ overrides → PermissionViewPolicy。
 * 镜像文档：docs/代码镜像/core/binder/proxy/identity/GuestPermissionDecision.md
 */
class GuestPermissionDecision(private val context: Context) {

    fun decide(
        packageName: String,
        permission: String,
        instanceId: String?,
        declaredPermissions: List<String> = emptyList(),
        overrides: Map<String, Boolean> = emptyMap(),
        hostGranted: Boolean = false
    ): PermissionDecision {
        overrides[permission]?.let { return PermissionDecision(it, "override") }
        val global: PermissionPolicyConfig = GlobalPermissionConfigStore.load(context)
        val dir = instanceDir(instanceId)
        val guest: GuestPermissionConfig = GuestPermissionConfigStore.load(dir)
        val used = UsedPermissionTracker.used(packageName).contains(permission)
        return PermissionViewPolicy.decide(
            permission = permission,
            declaredByGuest = declaredPermissions.contains(permission),
            usedByGuest = used,
            hostGranted = hostGranted,
            systemDefined = isSystemDefined(permission),
            global = global,
            guest = guest
        )
    }

    /** guest 用到该权限时记录（auto-grant 最小权限集的 used 集）。 */
    fun noteUsed(packageName: String, permission: String) {
        UsedPermissionTracker.record(packageName, permission)
    }

    fun instanceDir(instanceId: String?): File? {
        if (instanceId.isNullOrBlank()) return null
        return File(
            context.filesDir,
            "${VirtualConstants.VIRTUAL_DIR}/${VirtualConstants.VIRTUAL_DATA_DIR}/$instanceId"
        )
    }

    private fun isSystemDefined(permission: String): Boolean {
        return try {
            context.packageManager.getPermissionInfo(permission, 0)
            true
        } catch (_: Throwable) {
            false
        }
    }
}
