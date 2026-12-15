package com.nextvm.core.binder.proxy.packagemanager

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * 容器全局包配置（2026-12-15）：宿主全局包名 + 全局白名单。
 * 文件 `<container files>/packages-global.json`；首次自动从实机采样，之后可手改，≤1s 生效。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/GlobalPackageConfigStore.md
 */
data class GlobalPackageConfig(
    val hostPackages: Set<String> = emptySet(),
    val globalWhitelist: Set<String> = emptySet(),
)

object GlobalPackageConfigStore {

    private const val FILE_NAME = "packages-global.json"
    private const val DEFAULT_GLOBAL_WHITELIST = "com.google.android.webview,com.android.webview"

    @Volatile private var cachedPath: String? = null
    @Volatile private var cachedMtime: Long = -1L
    @Volatile private var cachedStamp: Long = -1L
    @Volatile private var cached: GlobalPackageConfig = GlobalPackageConfig()

    fun load(context: Context): GlobalPackageConfig {
        return try {
            val f = File(context.filesDir, FILE_NAME)
            val now = System.currentTimeMillis()
            if (cachedPath == f.absolutePath && now - cachedStamp < 1000L) return cached
            if (!f.exists()) {
                val pkgs: List<String> = try {
                    HostPackageQuery.installedApplicationPackages()
                } catch (_: Throwable) {
                    emptyList()
                }
                val wl = DEFAULT_GLOBAL_WHITELIST.split(",")
                val json = JSONObject()
                    .put("hostPackages", JSONArray(pkgs))
                    .put("globalWhitelist", JSONArray(wl))
                f.writeText(json.toString(2))
                val cfg = GlobalPackageConfig(pkgs.toSet(), wl.toSet())
                cachedPath = f.absolutePath
                cachedMtime = f.lastModified()
                cachedStamp = now
                cached = cfg
                return cfg
            }
            val mt = f.lastModified()
            if (cachedPath == f.absolutePath && cachedMtime == mt) {
                cachedStamp = now
                return cached
            }
            val j = JSONObject(f.readText())
            val cfg = GlobalPackageConfig(
                readSet(j.optJSONArray("hostPackages")),
                readSet(j.optJSONArray("globalWhitelist")),
            )
            cachedPath = f.absolutePath
            cachedMtime = mt
            cachedStamp = now
            cached = cfg
            cfg
        } catch (_: Throwable) {
            GlobalPackageConfig()
        }
    }

    private fun readSet(arr: JSONArray?): Set<String> {
        val out = HashSet<String>()
        if (arr != null) for (i in 0 until arr.length()) out.add(arr.optString(i))
        return out
    }
}
