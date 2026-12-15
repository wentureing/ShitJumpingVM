package com.nextvm.core.binder.proxy.packagemanager

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * 每 guest 的包配置：可调用白名单 + 对其他 guest（虚拟包）的可见性。
 * 文件 `<container files>/virtual/data/<instanceId>/files/package-config.json`；≤1s 生效。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/PackageConfigStore.md
 */
data class PackageConfig(
    val visibleHostPackages: Set<String> = emptySet(),
    val hiddenHostPackages: Set<String> = emptySet(),
    val hiddenVirtualPackages: Set<String> = emptySet(),
)

object PackageConfigStore {

    @Volatile private var cachedPath: String? = null
    @Volatile private var cachedMtime: Long = -1L
    @Volatile private var cachedStamp: Long = -1L
    @Volatile private var cached: PackageConfig = PackageConfig()

    fun load(context: Context, instanceId: String?): PackageConfig {
        if (instanceId.isNullOrEmpty()) return PackageConfig()
        return try {
            val dir = File(File(context.filesDir, "virtual/data/$instanceId"), "files")
            val f = File(dir, "package-config.json")
            val now = System.currentTimeMillis()
            if (cachedPath == f.absolutePath && now - cachedStamp < 1000L) return cached
            if (!f.exists()) {
                dir.mkdirs()
                val json = JSONObject()
                    .put("visibleHostPackages", JSONArray())
                    .put("hiddenHostPackages", JSONArray())
                    .put("hiddenVirtualPackages", JSONArray())
                f.writeText(json.toString(2))
                val cfg = PackageConfig()
                cachedPath = f.absolutePath
                cachedMtime = f.lastModified()
                cachedStamp = now
                cached = cfg
                return cfg
            }
            var mt = f.lastModified()
            if (cachedPath == f.absolutePath && cachedMtime == mt) {
                cachedStamp = now
                return cached
            }
            val j = JSONObject(f.readText())
            val cfg = PackageConfig(
                readSet(j.optJSONArray("visibleHostPackages")),
                readSet(j.optJSONArray("hiddenHostPackages")),
                readSet(j.optJSONArray("hiddenVirtualPackages")),
            )
            // 旧结构迁移（2026-12-15）：缺 hiddenHostPackages / hiddenVirtualPackages 时重写为新模板，
            // 保留 visibleHostPackages；hostPackages 字段已迁到容器全局 packages-global.json。
            if (!j.has("hiddenHostPackages") || !j.has("hiddenVirtualPackages")) {
                try {
                    val out = JSONObject()
                        .put("visibleHostPackages", JSONArray(cfg.visibleHostPackages.toList()))
                        .put("hiddenHostPackages", JSONArray())
                        .put("hiddenVirtualPackages", JSONArray())
                    f.writeText(out.toString(2))
                    mt = f.lastModified()
                } catch (_: Throwable) {
                }
            }
            cachedPath = f.absolutePath
            cachedMtime = mt
            cachedStamp = now
            cached = cfg
            cfg
        } catch (_: Throwable) {
            PackageConfig()
        }
    }

    private fun readSet(arr: JSONArray?): Set<String> {
        val out = HashSet<String>()
        if (arr != null) for (i in 0 until arr.length()) out.add(arr.optString(i))
        return out
    }
}
