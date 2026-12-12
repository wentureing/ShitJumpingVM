package com.nextvm.core.virtualization.orchestration

import android.content.Context
import android.content.pm.ApplicationInfo
import com.nextvm.core.common.diagnostics.DiagFiles
import com.nextvm.core.common.diagnostics.DiagOutput
import com.nextvm.core.model.VirtualConstants
import com.nextvm.core.sandbox.SandboxManager
import com.nextvm.core.hook.NativeHookBridge
import com.nextvm.core.virtualization.diagnostics.breadcrumb.GuestBreadcrumb

import com.nextvm.core.model.VirtualApp
import timber.log.Timber
import java.io.File
import com.nextvm.core.virtualization.guestclassloader.GuestClassLoaderRegistry

/**
 * 框架 LoadedApk / ClassLoader 的构造与缓存（P2-3 块 2-b'）。
 *
 * 只做"构造"，不含业务流程；`VirtualEngine` 通过它拿 guest ClassLoader。
 * 镜像文档：`docs/代码镜像/core/virtualization/engine/FrameworkLoadedApkFactory.md`
 */
class FrameworkLoadedApkFactory(
    private val context: Context,
    private val sandboxManager: SandboxManager,
    private val nativeHookBridge: NativeHookBridge,
    private val virtualClassLoaderFactory: (apkPath: String, instanceId: String, parentDir: File, app: VirtualApp?) -> ClassLoader,
    private val virtualRootProvider: () -> File,
    private val findApp: (String) -> VirtualApp?,
    private val classLoaders: MutableMap<String, ClassLoader>,
    private val applicationInfoOf: (String) -> ApplicationInfo?,
    private val splitNamesOf: (String) -> Array<String>?,
    private val onStage: (String) -> Unit = {},
) {

    private val frameworkLoadedApks = mutableMapOf<String, Any>()

    /** 该实例的框架 LoadedApk（若框架路径真的生效了）。 */
    fun frameworkLoadedApkFor(instanceId: String): Any? = frameworkLoadedApks[instanceId]

    /** 取或建 guest ClassLoader（含 v137/v138/v139 的前置保证）。 */
    fun getOrCreateClassLoader(instanceId: String, apkPath: String): ClassLoader {
        // v138：建任何 classloader 之前必须同步装好 native hook（init 幂等）
        try {
            nativeHookBridge.initNativeHooks(context)
        } catch (e: Exception) {
            Timber.w("v138 native init failed: ${e.message}")
        }
        val app = findApp(instanceId)
        // v137：先注册文件 IO 重定向，再建 classloader（否则 DexPathList 为空被缓存）
        if (app != null && VirtualConstants.isPathFidelityGuest(app.packageName)) {
            try {
                nativeHookBridge.setupPathFidelityRedirections(
                    app.packageName,
                    instanceId,
                    sandboxManager.getAppDir(instanceId).absolutePath,
                    apkPath,
                )
            } catch (e: Exception) {
                Timber.w("v137-pathfidelity setup failed: ${e.message}")
            }
        }
        // v139 探针：记录建 classloader 之前的重定向状态（写独立文件，能活过崩溃）
        if (app != null && VirtualConstants.isPathFidelityGuest(app.packageName)) {
            try {
                val synth = VirtualConstants.syntheticApkPath(app.packageName)
                val synthOpen = try {
                    java.io.FileInputStream(synth).use { it.read(); "OK" }
                } catch (e: Exception) {
                    "FAIL ${e.javaClass.simpleName}:${e.message}"
                }
                val realOpen = try {
                    java.io.FileInputStream(apkPath).use { it.read(); "OK" }
                } catch (e: Exception) {
                    "FAIL ${e.javaClass.simpleName}:${e.message}"
                }
                val filesDir = File(sandboxManager.getAppDir(instanceId), "files")
                filesDir.mkdirs()
                DiagOutput.appendIn(
                    filesDir, DiagFiles.v139Probe(),
                    "cached=${classLoaders.containsKey(instanceId)} " +
                        "nativeAvailable=${nativeHookBridge.isNativeAvailable()} " +
                        "nativeCount=${nativeHookBridge.getNativeRedirectCount()} " +
                        "kotlinRules=${nativeHookBridge.getPathRedirectSnapshot()} " +
                        "synth=$synth synthOpen=$synthOpen apkPath=$apkPath realOpen=$realOpen\n",
                )
            } catch (e: Exception) {
                Timber.w("v139 probe failed: ${e.message}")
            }
        }
        return classLoaders.getOrPut(instanceId) {
            val root = virtualRootProvider()
            val app2 = findApp(instanceId)
            val frameworkCl = app2?.let { createFrameworkClassLoader(it) }
            val cl = frameworkCl ?: virtualClassLoaderFactory(apkPath, instanceId, root, app2)
            val packageName = app2?.packageName ?: instanceId.substringBefore('_')
            GuestClassLoaderRegistry.register(packageName, instanceId, cl)
            cl
        }
    }

    /** 通过框架自身机制（getPackageInfoNoCheck → LoadedApk）构造 LoadedApk；失败返回 null。 */
    fun createFrameworkLoadedApk(app: VirtualApp): Any? {
        frameworkLoadedApks[app.instanceId]?.let { cached ->
            GuestBreadcrumb.log(
                "createFrameworkLoadedApk cache hit pkg=${app.packageName} " + loadedApkWitness(cached),
            )
            return cached
        }
        return try {
            val baseInfo = applicationInfoOf(app.packageName) ?: return null
            val appInfo = ApplicationInfo(baseInfo).apply {
                sourceDir = app.apkPath
                publicSourceDir = app.apkPath
                dataDir = app.dataDir
                nativeLibraryDir = app.libDir
                processName = app.packageName
                targetSdkVersion = app.targetSdkVersion
                if (app.splitApkPaths.isNotEmpty()) {
                    splitSourceDirs = app.splitApkPaths.toTypedArray()
                    splitPublicSourceDirs = app.splitApkPaths.toTypedArray()
                    // LoadedApk 按 splitNames 与 splitSourceDirs 同步遍历；VPMS 副本为 null 会 NPE
                    splitNames = splitNamesOf(app.packageName)
                        ?: app.splitApkPaths.map { path ->
                            path.substringAfterLast('/').removeSuffix(".apk").substringAfter("_split_", "")
                        }.toTypedArray()
                }
                uid = android.os.Process.myUid()
                deviceProtectedDataDir = dataDir
                if (app.applicationClassName != null) {
                    className = app.applicationClassName
                }
            }
            val atClass = Class.forName("android.app.ActivityThread")
            val activityThread = atClass.getMethod("currentActivityThread").invoke(null) ?: return null
            val compatClass = Class.forName("android.content.res.CompatibilityInfo")
            val compat = compatClass.getField("DEFAULT_COMPATIBILITY_INFO").get(null)
            GuestBreadcrumb.log(
                "createFrameworkLoadedApk call pkg=${app.packageName} appInfo.packageName=" +
                    appInfo.packageName + " appInfo.className=" + appInfo.className +
                    " appInfo.sourceDir=" + appInfo.sourceDir,
            )
            val loadedApk = atClass
                .getMethod("getPackageInfoNoCheck", ApplicationInfo::class.java, compatClass)
                .invoke(activityThread, appInfo, compat)
                ?: return null
            GuestBreadcrumb.log(
                "createFrameworkLoadedApk result " + loadedApkWitness(loadedApk) +
                    mPackagesWitness(app.packageName),
            )
            frameworkLoadedApks[app.instanceId] = loadedApk
            loadedApk
        } catch (e: Exception) {
            Timber.w(e, "Framework LoadedApk failed for ${app.packageName}")
            null
        }
    }

    private fun createFrameworkClassLoader(app: VirtualApp): ClassLoader? =
        try {
            val loadedApk = createFrameworkLoadedApk(app) ?: return null
            val classLoader = loadedApk.javaClass.getMethod("getClassLoader")
                .invoke(loadedApk) as? ClassLoader
                ?: return null
            Timber.i(
                "Framework LoadedApk classloader for ${app.packageName}: " +
                    "${classLoader.javaClass.name}, parents: ${parentChainOf(classLoader)}",
            )
            classLoader
        } catch (e: Exception) {
            Timber.w(e, "Framework classloader failed for ${app.packageName}, falling back to manual")
            null
        }

    /** v52 诊断：LoadedApk 的身份摘要（永不抛）。 */
    private fun loadedApkWitness(loadedApk: Any): String {
        fun field(name: String): Any? = try {
            var cls: Class<*>? = loadedApk.javaClass
            var f: java.lang.reflect.Field? = null
            while (cls != null && f == null) {
                f = try {
                    cls.getDeclaredField(name)
                } catch (e: NoSuchFieldException) {
                    null
                }
                if (f == null) cls = cls.superclass
            }
            f?.apply { isAccessible = true }?.get(loadedApk)
        } catch (e: Exception) {
            null
        }
        val ai = field("mApplicationInfo") as? ApplicationInfo
        val app = field("mApplication")
        val appDesc = if (app == null) "null" else app.javaClass.name + "#" + System.identityHashCode(app)
        return "loadedApk=#" + System.identityHashCode(loadedApk) +
            " mPackageName=" + field("mPackageName") +
            " ai.packageName=" + ai?.packageName +
            " ai.sourceDir=" + ai?.sourceDir +
            " mApplication=" + appDesc
    }

    /** v52 诊断：mPackages 里 guest/host 的 LoadedApk 身份哈希（永不抛）。 */
    private fun mPackagesWitness(guestPackageName: String): String =
        try {
            val atClass = Class.forName("android.app.ActivityThread")
            val activityThread = atClass.getMethod("currentActivityThread").invoke(null)
                ?: return " mPackages=<no ActivityThread>"
            var cls: Class<*>? = atClass
            var f: java.lang.reflect.Field? = null
            while (cls != null && f == null) {
                f = try {
                    cls.getDeclaredField("mPackages")
                } catch (e: NoSuchFieldException) {
                    null
                }
                if (f == null) cls = cls.superclass
            }
            f?.isAccessible = true
            val packages = f?.get(activityThread) as? android.util.ArrayMap<*, *>
                ?: return " mPackages=<null>"
            fun refHash(key: String): Int {
                val ref = packages[key] as? java.lang.ref.WeakReference<*>
                val obj = ref?.get() ?: return -1
                return System.identityHashCode(obj)
            }
            " mPackages[guest]=#" + refHash(guestPackageName) +
                " mPackages[host]=#" + refHash(context.packageName)
        } catch (e: Exception) {
            " mPackages=<error ${e.javaClass.simpleName}>"
        }

    /** ClassLoader 父链（诊断用）。 */
    private fun parentChainOf(classLoader: ClassLoader): String {
        val names = mutableListOf<String>()
        var current: ClassLoader? = classLoader.parent
        while (current != null) {
            names.add(current.javaClass.simpleName)
            current = current.parent
        }
        return names.joinToString(" -> ")
    }
}
