package com.nextvm.core.apk

import android.content.res.AssetManager
import android.content.res.XmlResourceParser
import org.xmlpull.v1.XmlPullParser
import timber.log.Timber

/** 清单里的一个组件声明（activity / service / provider / receiver）。 */
data class ManifestComponent(
    val name: String,
    val theme: Int = 0,
    val authority: String? = null,
)

/**
 * `AndroidManifest.xml` 的结构化提取结果。
 *
 * 纯数据，不含 Android 运行时对象（`PackageInfo` / `ApplicationInfo` 由调用方按需构造）。
 */
data class ManifestExtract(
    val packageName: String,
    val versionCode: Long,
    val versionName: String,
    val minSdk: Int,
    val targetSdk: Int,
    val applicationClassName: String?,
    val appThemeResId: Int,
    val activities: List<ManifestComponent>,
    val services: List<ManifestComponent>,
    val providers: List<ManifestComponent>,
    val receivers: List<ManifestComponent>,
    val permissions: List<String>,
    val mainActivity: String?,
)

/**
 * 从 APK 的 `AndroidManifest.xml` 提取结构化清单。
 *
 * 为什么不用 `PackageManager.getPackageArchiveInfo`：它会触发 AconfigFlags 初始化并读
 * `/vendor/etc/aconfig_flags.pb`，在虚拟环境里 ENOENT。这里走 `AssetManager.addAssetPath`
 * + `openXmlResourceParser`，不依赖系统的包扫描。
 *
 * 说明见 docs/代码镜像/core/apk/ApkManifestExtractor.md
 */
object ApkManifestExtractor {

    private const val TAG = "ApkManifestExtractor"
    private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"

    /** 解析失败（打不开 APK / 无 package 名）返回 null，不抛。 */
    fun extract(apkPath: String): ManifestExtract? {
        var assetManager: AssetManager? = null
        try {
            assetManager = AssetManager::class.java
                .getDeclaredConstructor().apply { isAccessible = true }.newInstance()

            val addAssetPath = AssetManager::class.java
                .getDeclaredMethod("addAssetPath", String::class.java)
            addAssetPath.isAccessible = true
            val cookie = addAssetPath.invoke(assetManager, apkPath) as Int
            if (cookie == 0) {
                Timber.tag(TAG).w("addAssetPath failed for %s", apkPath)
                return null
            }

            val parser = assetManager.openXmlResourceParser(cookie, "AndroidManifest.xml")
            try {
                return parse(parser)
            } finally {
                try { parser.close() } catch (_: Exception) {}
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "extract failed for %s", apkPath)
            return null
        } finally {
            try { assetManager?.close() } catch (_: Exception) {}
        }
    }

    /**
     * 注意参数类型是 [XmlResourceParser] 而不是 [XmlPullParser]：
     * 后者没有 `getAttributeResourceValue`（那是 AttributeSet 的方法），
     * 而 `AssetManager.openXmlResourceParser` 返回的正是两者兼有的实现。
     */
    private fun parse(parser: XmlResourceParser): ManifestExtract? {
        var packageName: String? = null
        var versionName = "unknown"
        var versionCode = 0L
        var minSdk = 1
        var targetSdk = 35
        var applicationClassName: String? = null
        var appThemeResId = 0

        val activities = mutableListOf<ManifestComponent>()
        val services = mutableListOf<ManifestComponent>()
        val providers = mutableListOf<ManifestComponent>()
        val receivers = mutableListOf<ManifestComponent>()
        val permissions = mutableListOf<String>()

        // 当前正在解析的组件（用于 END_TAG 时落盘带 theme/authority 的条目）
        var pendingActivity: Pair<String, Int>? = null
        var pendingInIntentFilter = false
        var hasActionMain = false
        var hasCategoryLauncher = false
        var mainActivity: String? = null

        var eventType = parser.eventType
        while (eventType != XmlPullParser.END_DOCUMENT) {
            when (eventType) {
                XmlPullParser.START_TAG -> {
                    when (parser.name) {
                        "manifest" -> {
                            packageName = parser.getAttributeValue(null, "package")
                            parser.getAttributeValue(ANDROID_NS, "versionName")
                                ?.let { versionName = it }
                            versionCode = parser.getAttributeValue(ANDROID_NS, "versionCode")
                                ?.toLongOrNull() ?: 0L
                        }
                        "uses-sdk" -> {
                            parser.getAttributeValue(ANDROID_NS, "minSdkVersion")
                                ?.toIntOrNull()?.let { minSdk = it }
                            parser.getAttributeValue(ANDROID_NS, "targetSdkVersion")
                                ?.toIntOrNull()?.let { targetSdk = it }
                        }
                        "application" -> {
                            appThemeResId =
                                parser.getAttributeResourceValue(ANDROID_NS, "theme", 0)
                            applicationClassName = parser.getAttributeValue(ANDROID_NS, "name")
                                ?.let { resolveComponentName(packageName, it) }
                        }
                        "activity", "activity-alias" -> {
                            val name = parser.getAttributeValue(ANDROID_NS, "name")
                                ?.let { resolveComponentName(packageName, it) }
                            if (name != null) {
                                val theme =
                                    parser.getAttributeResourceValue(ANDROID_NS, "theme", 0)
                                pendingActivity = name to theme
                            }
                            hasActionMain = false
                            hasCategoryLauncher = false
                        }
                        "service" -> parser.getAttributeValue(ANDROID_NS, "name")
                            ?.let { resolveComponentName(packageName, it) }
                            ?.let { services.add(ManifestComponent(it)) }
                        "provider" -> {
                            val name = parser.getAttributeValue(ANDROID_NS, "name")
                                ?.let { resolveComponentName(packageName, it) }
                            if (name != null) {
                                providers.add(
                                    ManifestComponent(
                                        name = name,
                                        authority = parser.getAttributeValue(null, "authorities")
                                    )
                                )
                            }
                        }
                        "receiver" -> parser.getAttributeValue(ANDROID_NS, "name")
                            ?.let { resolveComponentName(packageName, it) }
                            ?.let { receivers.add(ManifestComponent(it)) }
                        "uses-permission" -> parser.getAttributeValue(ANDROID_NS, "name")
                            ?.let { permissions.add(it) }
                        "intent-filter" -> pendingInIntentFilter = true
                        "action" -> if (pendingInIntentFilter) {
                            parser.getAttributeValue(ANDROID_NS, "name")
                                ?.let { if (it == ACTION_MAIN) hasActionMain = true }
                        }
                        "category" -> if (pendingInIntentFilter) {
                            parser.getAttributeValue(ANDROID_NS, "name")
                                ?.let { if (it == CATEGORY_LAUNCHER) hasCategoryLauncher = true }
                        }
                    }
                }
                XmlPullParser.END_TAG -> {
                    when (parser.name) {
                        "intent-filter" -> {
                            val cur = pendingActivity?.first
                            if (hasActionMain && hasCategoryLauncher &&
                                cur != null && mainActivity == null
                            ) {
                                mainActivity = cur
                            }
                            pendingInIntentFilter = false
                        }
                        "activity", "activity-alias" -> {
                            pendingActivity?.let { activities.add(ManifestComponent(it.first, it.second)) }
                            pendingActivity = null
                        }
                    }
                }
            }
            eventType = parser.next()
        }

        val pkg = packageName ?: run {
            Timber.tag(TAG).e("no package name found")
            return null
        }

        return ManifestExtract(
            packageName = pkg,
            versionCode = versionCode,
            versionName = versionName,
            minSdk = minSdk,
            targetSdk = targetSdk,
            applicationClassName = applicationClassName,
            appThemeResId = appThemeResId,
            activities = activities,
            services = services,
            providers = providers,
            receivers = receivers,
            permissions = permissions,
            mainActivity = mainActivity ?: activities.firstOrNull()?.name,
        )
    }

    /**
     * 相对类名（`.Foo` / `Foo`）补全成全限定名。
     *
     * 空名字或空包名时**原样返回**：上游两份实现（`ApkParser.resolveComponentName` /
     * `PackageManagerProxy.resolveClassName`）对空名字会拼出 `pkg.` 这种垃圾值，
     * 这里收口（无调用者受影响 —— `parseApkDirect` 自 2026-09-26 起没有调用者）。
     */
    internal fun resolveComponentName(packageName: String?, name: String): String {
        if (name.isEmpty() || packageName.isNullOrEmpty()) return name
        if (name.startsWith(".")) return "$packageName$name"
        if (!name.contains(".")) return "$packageName.$name"
        return name
    }

    private const val ACTION_MAIN = "android.intent.action.MAIN"
    private const val CATEGORY_LAUNCHER = "android.intent.category.LAUNCHER"
}
