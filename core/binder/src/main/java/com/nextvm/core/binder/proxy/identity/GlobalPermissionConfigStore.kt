package com.nextvm.core.binder.proxy.identity

import android.content.Context
import com.nextvm.core.model.identity.PermissionModes
import com.nextvm.core.model.identity.PermissionPolicyConfig
import com.nextvm.core.model.identity.UnknownPermissionModes
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * 全局权限配置（`<container files>/permissions-global.json`）。
 * 镜像文档：docs/代码镜像/core/binder/proxy/identity/GlobalPermissionConfigStore.md
 */
object GlobalPermissionConfigStore {

    const val FILE_NAME = "permissions-global.json"

    @Volatile private var cachedPath: String? = null
    @Volatile private var cachedMtime: Long = -1L
    @Volatile private var cached: PermissionPolicyConfig = PermissionPolicyConfig()

    fun fileOf(context: Context): File = File(context.filesDir, FILE_NAME)

    fun load(context: Context): PermissionPolicyConfig {
        val f = fileOf(context)
        val mt = if (f.exists()) f.lastModified() else -1L
        if (cachedPath == f.absolutePath && cachedMtime == mt) return cached
        val cfg = if (!f.exists()) PermissionPolicyConfig() else parse(f)
        cachedPath = f.absolutePath
        cachedMtime = mt
        cached = cfg
        return cfg
    }

    fun write(context: Context, cfg: PermissionPolicyConfig): Boolean {
        return try {
            val j = JSONObject()
                .put("schema", 1)
                .put("defaultMode", cfg.defaultMode)
                .put("grant", JSONArray(cfg.grant.toList()))
                .put("deny", JSONArray(cfg.deny.toList()))
                .put("unknownPermission", cfg.unknownPermission)
            val f = fileOf(context)
            f.writeText(j.toString(2))
            clearCache()
            true
        } catch (_: Throwable) {
            false
        }
    }

    fun clearCache() {
        cachedPath = null
        cachedMtime = -1L
    }

    private fun parse(f: File): PermissionPolicyConfig {
        return try {
            val j = JSONObject(f.readText())
            PermissionPolicyConfig(
                defaultMode = j.optString("defaultMode", PermissionModes.AUTO_GRANT),
                grant = readSet(j.optJSONArray("grant")),
                deny = readSet(j.optJSONArray("deny")),
                unknownPermission = j.optString(
                    "unknownPermission", UnknownPermissionModes.DENY
                )
            )
        } catch (_: Throwable) {
            PermissionPolicyConfig()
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
