package com.nextvm.core.binder.proxy.packagemanager

import android.app.AppGlobals
import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * 每 guest 的包信息配置（2026-12-15，S1 骨架落地）。
 *
 * 文件：`<container files>/virtual/data/<instanceId>/files/package-config.json`
 *   { "visibleHostPackages": [], "hostPackages": ["..."] }
 * - visibleHostPackages 默认空（严格隐藏）；容器侧用自己能取得的信息生成 hostPackages 快照；
 * - 文件可被用户/容器修改；按 path + mtime 缓存，改动后自动失效。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/PackageConfigStore.md
 */
data class PackageConfig(
    val visibleHostPackages: Set<String> = emptySet(),
    val hostPackages: List<String> = emptyList(),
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
                // 容器侧用能取得的信息初始化：hostPackages = 宿主真实 PM 的包名快照（绕开代理）
                val pkgs: List<String> = try {
                    AppGlobals.getInitialApplication()?.packageManager
                        ?.getInstalledApplications(0)?.map { it.packageName }?.sorted() ?: emptyList()
                } catch (_: Throwable) {
                    emptyList()
                }
                val json = JSONObject()
                    .put("visibleHostPackages", JSONArray())
                    .put("hostPackages", JSONArray(pkgs))
                f.writeText(json.toString(2))
                cachedPath = f.absolutePath
                cachedMtime = f.lastModified()
                cachedStamp = now
                cached = PackageConfig(emptySet(), pkgs)
                return cached
            }
            val mt = f.lastModified()
            if (cachedPath == f.absolutePath && cachedMtime == mt) {
                cachedStamp = now
                return cached
            }
            val j = JSONObject(f.readText())
            val arr = j.optJSONArray("visibleHostPackages")
            val visible = HashSet<String>()
            if (arr != null) for (i in 0 until arr.length()) visible.add(arr.optString(i))
            val cfg = PackageConfig(visible, emptyList())
            cachedPath = f.absolutePath
            cachedMtime = mt
            cachedStamp = now
            cached = cfg
            cfg
        } catch (_: Throwable) {
            PackageConfig()
        }
    }
}
