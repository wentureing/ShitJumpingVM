package com.nextvm.core.binder.proxy.identity

import com.nextvm.core.model.identity.GuestPermissionConfig
import com.nextvm.core.model.identity.PermissionModes
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * guest 权限配置（`<instance>/permissions.json`）。
 * 镜像文档：docs/代码镜像/core/binder/proxy/identity/GuestPermissionConfigStore.md
 */
object GuestPermissionConfigStore {

    const val FILE_NAME = "permissions.json"

    fun fileOf(instanceDir: File): File = File(instanceDir, FILE_NAME)

    fun load(instanceDir: File?): GuestPermissionConfig {
        if (instanceDir == null) return GuestPermissionConfig()
        val f = fileOf(instanceDir)
        if (!f.exists()) return GuestPermissionConfig()
        return try {
            val j = JSONObject(f.readText())
            GuestPermissionConfig(
                mode = j.optString("mode", PermissionModes.GUEST_INHERIT),
                grant = readSet(j.optJSONArray("grant")),
                deny = readSet(j.optJSONArray("deny"))
            )
        } catch (_: Throwable) {
            GuestPermissionConfig()
        }
    }

    fun write(instanceDir: File, cfg: GuestPermissionConfig): Boolean {
        return try {
            val j = JSONObject()
                .put("schema", 1)
                .put("mode", cfg.mode)
                .put("grant", JSONArray(cfg.grant.toList()))
                .put("deny", JSONArray(cfg.deny.toList()))
            if (!instanceDir.exists()) instanceDir.mkdirs()
            fileOf(instanceDir).writeText(j.toString(2))
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun readSet(a: JSONArray?): Set<String> {
        if (a == null) return emptySet()
        val out = mutableSetOf<String>()
        for (i in 0 until a.length()) {
            val s = a.optString(i, "")
            if (s.isNotBlank()) out.add(s)
        }
        return out
    }
}
