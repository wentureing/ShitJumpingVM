package com.nextvm.core.binder.proxy.identity

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * 「guest 实际用到的权限」记录（auto-grant 最小权限集的依据）。
 * 镜像文档：docs/代码镜像/core/binder/proxy/identity/UsedPermissionTracker.md
 *
 * - 运行时：代理在收到 guest 的 `checkPermission*` 时 `record(pkg, perm)`；
 * - 基线：`<instance>/permissions-used.json`（从容器外/真机采样或上次运行落盘）可预载。
 */
object UsedPermissionTracker {

    const val FILE_NAME = "permissions-used.json"

    private val usedByPackage = ConcurrentHashMap<String, MutableSet<String>>()

    fun record(packageName: String, permission: String) {
        if (packageName.isBlank() || permission.isBlank()) return
        usedByPackage.getOrPut(packageName) { ConcurrentHashMap.newKeySet() }.add(permission)
    }

    fun used(packageName: String): Set<String> =
        usedByPackage[packageName]?.toSet() ?: emptySet()

    fun clear() {
        usedByPackage.clear()
    }

    fun fileOf(instanceDir: File): File = File(instanceDir, FILE_NAME)

    fun load(instanceDir: File?, packageName: String) {
        if (instanceDir == null) return
        val f = fileOf(instanceDir)
        if (!f.exists()) return
        try {
            val arr = JSONObject(f.readText()).optJSONArray("used") ?: return
            val set = usedByPackage.getOrPut(packageName) { ConcurrentHashMap.newKeySet() }
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "")
                if (s.isNotBlank()) set.add(s)
            }
        } catch (_: Throwable) {
        }
    }

    fun save(instanceDir: File, packageName: String): Boolean {
        return try {
            if (!instanceDir.exists()) instanceDir.mkdirs()
            val j = JSONObject().put("schema", 1)
                .put("used", JSONArray(used(packageName).toList()))
            fileOf(instanceDir).writeText(j.toString(2))
            true
        } catch (_: Throwable) {
            false
        }
    }
}
