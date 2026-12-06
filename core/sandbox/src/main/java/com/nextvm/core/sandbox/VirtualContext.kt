package com.nextvm.core.sandbox

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.IBinder
import com.nextvm.core.model.VirtualConstants
import timber.log.Timber
import java.io.File

/**
 * VirtualContext — ContextWrapper that redirects all file I/O to the sandbox.
 *
 * When a guest app calls context.getFilesDir(), context.getCacheDir(), etc.,
 * this wrapper returns sandboxed paths instead of the real ones.
 *
 * Also overrides getPackageName() to return the guest app's package name
 * so the app thinks it's running as its original identity.
 */
class VirtualContext(
    base: Context,
    private val instanceId: String,
    private val guestPackageName: String,
    private val sandboxManager: SandboxManager
) : ContextWrapper(base) {

    private val appDir: File = sandboxManager.getAppDir(instanceId)

    // v135 path fidelity (CM-gated experiment): Java-layer getters return
    // stock-install-looking paths; the native redirect rules registered at
    // guest bind (v135-pathfidelity) map those paths back to the sandbox,
    // so file I/O keeps working while the STRING values look real.
    private val pathFidelity: Boolean =
        VirtualConstants.isPathFidelityGuest(guestPackageName)

    /**
     * 内容目录（files/cache/external/obb/media）是否用合成路径。
     *
     * **2026-11-25 起默认 false**：WebView 的渲染跑在 isolated 进程
     * （com.google.android.webview:sandboxed_process0，独立 uid），它既没有我们的
     * hook、也不受我们的路径翻译约束。假路径（/data/user/0/<guest>/...）在真机上
     * 根本不存在，WebView 打开 file:// 会直接 ERR_FILE_NOT_FOUND —— 实测 W18 与
     * 主页空白都是这个原因。
     *
     * 保留 pathFidelity 的部分：getDataDir() / ApplicationInfo.dataDir 仍然返回
     * 合成路径（那是反双开检测最常看的地方），其余内容目录返回**真实沙箱路径**，
     * 这样文件真的存在，WebView 也能读到。
     *
     * 代价：guest 自己看到的内容目录里含宿主包名（暂时接受）。
     * 详见 docs/架构/架构-WebView假路径换真路径.md
     */
    private val contentPathsUseReal: Boolean = false

    private companion object {
        /** B 态内容目录根：共享存储里**不含包名以外标识**的自建目录（实测 text/html）。 */
        const val EXTERNAL_CONTENT_ROOT = "/storage/emulated/0/vsandbox"
    }

    /**
     * 内容目录三态（B 态 / A 态 / 现状）：
     *  - [rel] != null 且该 guest 在"内容目录外部化名单"里 → `/storage/emulated/0/vsandbox/<pkg>/<rel>`
     *    （真实可读、不含宿主包名 ⇒ WebView `file://` 得 text/html；不依赖路径翻译）
     *  - 否则合成（pathFidelity） / 沙箱真路径（现状）。
     * 说明见 docs/设计/设计-内容目录三态与真假取舍.md
     */
    private fun contentDir(sandboxDir: File, rel: String? = null, synthetic: () -> File): File {
        if (rel != null &&
            com.nextvm.core.model.PathSpoofConfig.isExternalContentListed(guestPackageName)
        ) {
            val dir = File(EXTERNAL_CONTENT_ROOT, "$guestPackageName/$rel")
            dir.mkdirs()
            val nomedia = File(dir, ".nomedia")
            if (!nomedia.exists()) runCatching { nomedia.createNewFile() }
            return dir
        }
        return if (shouldUseSyntheticContent(pathFidelity, contentPathsUseReal)) synthetic() else sandboxDir
    }


    /** Cached meta-data bundle from guest APK (parsed once) */
    private var cachedGuestMetaData: android.os.Bundle? = null

    /**
     * Cache the real base context (unwrapped) to prevent infinite delegation loops.
     * When VirtualContext wraps an Activity (itself a ContextWrapper), methods like
     * getDisplay() / getDisplayNoVerify() can recurse infinitely through the
     * ContextWrapper chain. We unwrap once at construction to break the loop.
     */
    private val realBaseContext: Context = run {
        var ctx: Context = base
        while (ctx is ContextWrapper && ctx !is android.app.Application) {
            val inner = ctx.baseContext ?: break
            if (inner === ctx) break  // self-reference guard
            ctx = inner
        }
        ctx
    }

    // === Display fix — prevents StackOverflowError ===

    @SuppressLint("NewApi")
    override fun getDisplay(): android.view.Display? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                realBaseContext.display
            } else {
                @Suppress("DEPRECATION")
                val wm = realBaseContext.getSystemService(WINDOW_SERVICE) as? android.view.WindowManager
                @Suppress("DEPRECATION")
                wm?.defaultDisplay
            }
        } catch (_: Exception) {
            // Fallback: get default display from WindowManager
            try {
                val wm = realBaseContext.getSystemService(WINDOW_SERVICE) as? android.view.WindowManager
                @Suppress("DEPRECATION")
                wm?.defaultDisplay
            } catch (_: Exception) { null }
        }
    }

    @Volatile
    private var autofillSuppressedLogged = false

    override fun getSystemService(name: String): Any? {
        // v132-autofill: service-level Autofill disable. launch159
        // proved attribute-level disable (decor v129 + per-view
        // v131) does not stop sessions: startSession still runs
        // and blocks main ~5.5s on a never-answered service call.
        // The guest has no working autofill service, so report
        // none: Views that null-check the manager skip the
        // session entirely. Host contexts are untouched.
        // Literal "autofill": this SDK stub does not expose the
        // Context.AUTOFILL_SERVICE symbol; the literal is the
        // constant's value since API 26.
        // NOTE: Context.getSystemService(Class) is final in
        // this SDK, so Class-based lookups cannot be cut here;
        // they delegate past this wrapper to the real base.
        // This String cut is the testable first variant: if
        // launch160 still stalls, the View path uses the Class
        // overload and the next step is an sCache stub.
        if (name == "autofill") {
            if (!autofillSuppressedLogged) {
                autofillSuppressedLogged = true
                Timber.tag("v132-autofill").i("autofill service suppressed for guest")
            }
            return null
        }
        // Prevent recursive getDisplay() through service lookup
        if (name == DISPLAY_SERVICE || name == WINDOW_SERVICE) {
            return realBaseContext.getSystemService(name)
        }
        return super.getSystemService(name)
    }

    // === File system overrides ===

    override fun getFilesDir(): File {
        val sandboxDir = sandboxManager.getFilesDir(instanceId)
        val dir = contentDir(sandboxDir, "files") {
            File(VirtualConstants.syntheticDataDir(guestPackageName), "files")
        }
        com.nextvm.core.common.DebugTrace.detail("ctx", "getFilesDir -> ${dir.absolutePath}")
        return dir
    }

    override fun getCacheDir(): File =
        contentDir(sandboxManager.getCacheDir(instanceId), "cache") {
            File(VirtualConstants.syntheticDataDir(guestPackageName), "cache")
        }


    override fun getCodeCacheDir(): File =
        contentDir(sandboxManager.getCodeCacheDir(instanceId)) {
            File(VirtualConstants.syntheticDataDir(guestPackageName), "code_cache")
        }


    override fun getDatabasePath(name: String): File {
        // Match framework behavior: absolute paths are returned as-is
        if (name.startsWith(File.separator)) return File(name)
        val dbDir = sandboxManager.getDatabasesDir(instanceId)
        return if (shouldUseSyntheticContent(pathFidelity, contentPathsUseReal)) {
            File(VirtualConstants.syntheticDataDir(guestPackageName), "databases/$name")
        } else {
            File(dbDir, name)
        }
    }

    override fun getDir(name: String, mode: Int): File {
        // 无论是否合成，沙箱目录都要先建（写入能落沙箱的前提）
        val sandboxDir = File(appDir, "app_$name").also { it.mkdirs() }
        return contentDir(sandboxDir) {
            File(VirtualConstants.syntheticDataDir(guestPackageName), "app_$name")
        }
    }

    override fun getExternalFilesDir(type: String?): File {
        // 先确保沙箱目录存在（无论如何都要建），再决定对外暴露哪条路径。
        val sandboxDir = sandboxManager.getExternalAppFilesDir(instanceId, guestPackageName, type)
        // pathFidelity：对外给 /storage/emulated/0/Android/data/<pkg>/files[/type]（真机形态），
        // I/O 由 setupAppRedirections 的规则映射回 sandboxDir。
        // 详见 docs/架构/架构-syntheticDataDir.md
        val dir = contentDir(
            sandboxDir,
            // 与真机同构：Android/data/<pkg>/files[/type] <-> external_data/files[/type]
            if (type != null) "external_data/files/$type" else "external_data/files",
        ) {
            val base = VirtualConstants.syntheticExternalDir(guestPackageName)
            File(if (type != null) "$base/files/$type" else "$base/files")
        }
        com.nextvm.core.common.DebugTrace.detail(
            "ctx", "getExternalFilesDir(type=$type) -> ${dir.absolutePath} exists=${dir.exists()}"
        )
        return dir
    }

    override fun getExternalFilesDirs(type: String?): Array<File> {
        return arrayOf(getExternalFilesDir(type))
    }

    override fun getExternalCacheDir(): File {
        val sandboxDir = sandboxManager.getExternalAppCacheDir(instanceId, guestPackageName)
        return contentDir(sandboxDir, "external_data/cache") {
            File(VirtualConstants.syntheticExternalCacheDir(guestPackageName))
        }
    }

    override fun getExternalCacheDirs(): Array<File> {
        return arrayOf(externalCacheDir)
    }

    @Suppress("DEPRECATION")
    override fun getExternalMediaDirs(): Array<File> {
        val sandboxDir = sandboxManager.getExternalMediaDir(instanceId, guestPackageName)
        return arrayOf(
            contentDir(sandboxDir) { File(VirtualConstants.syntheticMediaDir(guestPackageName)) }
        )
    }

    override fun getObbDir(): File {
        val sandboxDir = sandboxManager.getExternalObbDir(instanceId, guestPackageName)
        return contentDir(sandboxDir) {
            File(VirtualConstants.syntheticObbDir(guestPackageName))
        }
    }

    override fun getObbDirs(): Array<File> {
        return arrayOf(obbDir)
    }

    override fun getNoBackupFilesDir(): File =
        contentDir(File(appDir, "no_backup").also { it.mkdirs() }) {
            File(VirtualConstants.syntheticDataDir(guestPackageName), "no_backup")
        }


    override fun getDataDir(): File {
        // v147：**这是 MIME 问题的关键点**。
        //
        // WebView 判断一个 file:// 是否"落在自己的数据目录内"，用的是
        // context.getDataDir()（不是 getApplicationInfo().dataDir —— v146 已证明改那个无效）。
        // 实测证据：沙箱里存在 <instance>/app_webview_<pkg>/，说明 WebView 确实用
        // VirtualContext 的目录方法拿数据目录；此前 getDataDir() 始终返回沙箱 appDir，
        // 而待加载的 html 也在 appDir/files 下 -> 「文件在 dataDir 内」-> 走特殊分支 -> text/plain。
        val dir = if (shouldUseSyntheticMetadata(pathFidelity, detachedAppInfoEnabled())) {
            File(VirtualConstants.syntheticDataDir(guestPackageName))
        } else {
            appDir
        }
        val seq = dataDirLogSeq.getAndIncrement()
        val msg = "getDataDir -> ${dir.absolutePath}"
        if (seq < 4) {
            com.nextvm.core.common.DebugTrace.event("ctx", "#$seq $msg")
        } else {
            com.nextvm.core.common.DebugTrace.detail("ctx", "#$seq $msg")
        }
        return dir
    }

    // === SharedPreferences override ===

    override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences {
        // Android's ContextImpl.makeFilename() throws IllegalArgumentException if name
        // contains a path separator ('/').  The old code prepended the full sandbox path
        // which always contained '/'.
        //
        // Strategy: Flatten the name to a safe per-instance key (no '/' chars) and let
        // the base ContextImpl store it in the HOST's shared_prefs directory.  The
        // per-instance prefix ensures isolation between guest apps.
        //
        // Resulting files live under:
        //   /data/data/com.nextvm.app/shared_prefs/nextvm_{instanceId}_{name}.xml
        val safeName = name ?: "default"
        val isolatedName = "nextvm_${instanceId}_${safeName.replace('/', '_').replace('\\', '_')}"
        return super.getSharedPreferences(isolatedName, mode)
    }

    // === Identity overrides ===

    override fun getPackageName(): String = guestPackageName

    /**
     * Binder services validate the operation package against the host UID.
     * Keep getPackageName() virtual for guest code, but use the host identity
     * for framework operations such as Toast windows.
     */
    override fun getOpPackageName(): String = VirtualConstants.HOST_PACKAGE

    override fun getApplicationInfo(): ApplicationInfo {
        // v143：白名单 guest 返回**副本**，避免原地修改共享的 LoadedApk.mApplicationInfo。
        // 原因：VirtualApplicationManager 在 bind 时把 LoadedApk 的 dataDir 注入为 guest
        // 官方路径（让 WebView 的 file:// 不落在"自己的 dataDir 内"），而这里如果继续
        // 原地改 dataDir，注入值会被覆盖（探针 W36/W37 实测过）。
        val base = super.getApplicationInfo()
        val detached = detachedAppInfoEnabled()
        // v150：把决策结果写进 debug-trace。getApplicationInfo 是高频调用（Via 启动期几百次），
        // **只在结果变化时**记录，否则会把其他 detail 淹没。
        val snapshot = "detached=$detached baseDataDir=${base.dataDir} pkg=$guestPackageName"
        if (lastAppInfoLog.getAndSet(snapshot) != snapshot) {
            com.nextvm.core.common.DebugTrace.event("appInfo", snapshot)
        }
        val target = if (detached) ApplicationInfo(base) else base
        return target.apply {
            packageName = guestPackageName
            // v143-fix：白名单 guest **直接返回 guest 官方路径**。
            //
            // 为什么不再去 patch LoadedApk.mApplicationInfo：那条路已验证无效 ——
            // VirtualContext.super 拿到的是**容器 ContextImpl** 的 LoadedApk，
            // 与 guest application.mLoadedApk 不是同一个对象，注入值没人读
            // （探针 W37 实测：breadcrumb 显示注入成功，但读到的仍是沙箱路径）。
            dataDir = if (detached) {
                VirtualConstants.syntheticDataDir(guestPackageName)
            } else {
                appDir.absolutePath
            }
            nativeLibraryDir = sandboxManager.getLibDir(instanceId).absolutePath
            // Set sourceDir/publicSourceDir to the guest APK so that ReLinker,
            // GMS, and other libraries that read sourceDir to find native libs
            // or resources in the APK can locate the correct file.
            val guestApkPath = sandboxManager.getApkPath(instanceId)
            if (guestApkPath != null) {
                sourceDir = guestApkPath
                publicSourceDir = guestApkPath
            }

            // Inject guest APK's meta-data so SDKs (GMS, Firebase, AppLovin)
            // can read their <meta-data> tags. Without this, GMS throws
            // GooglePlayServicesMissingManifestValueException.
            // Use cached bundle to avoid re-parsing the APK on every call.
            val cached = cachedGuestMetaData
            if (cached != null) {
                metaData = cached
            } else if (guestApkPath != null) {
                try {
                    val pm = baseContext.packageManager
                    val pkgInfo = pm.getPackageArchiveInfo(
                        guestApkPath,
                        android.content.pm.PackageManager.GET_META_DATA
                    )
                    pkgInfo?.applicationInfo?.let { guestInfo ->
                        guestInfo.sourceDir = guestApkPath
                        guestInfo.publicSourceDir = guestApkPath
                    }
                    val guestMeta = pkgInfo?.applicationInfo?.metaData ?: android.os.Bundle()
                    // Ensure GMS version is always present
                    if (!guestMeta.containsKey("com.google.android.gms.version")) {
                        guestMeta.putInt("com.google.android.gms.version", 243431006)
                    }
                    cachedGuestMetaData = guestMeta
                    metaData = guestMeta
                } catch (_: Exception) {
                    val fallback = android.os.Bundle().apply {
                        putInt("com.google.android.gms.version", 243431006)
                    }
                    cachedGuestMetaData = fallback
                    metaData = fallback
                }
            }

            // v135 path fidelity: report stock-install paths instead of
            // sandbox paths. I/O on these is redirected by v135-pathfidelity.
            if (shouldUseSyntheticMetadata(pathFidelity)) {
                dataDir = VirtualConstants.syntheticDataDir(guestPackageName)
                nativeLibraryDir = VirtualConstants.syntheticLibDir(guestPackageName)
                val synthApk = VirtualConstants.syntheticApkPath(guestPackageName)
                sourceDir = synthApk
                publicSourceDir = synthApk
            }
        }
    }

    /**
     * v143：是否对当前 guest 启用「返回副本」的 ApplicationInfo。
     *
     * 仅当同时满足：`nextvm.webviewDataDirFake` 打开，且是该开关的白名单 guest
     * （先只 `com.sandbox.probe`）。非白名单走原逻辑，影响面严格限制。
     */
    /** v145：getApplicationInfo 诊断（只在结果变化时记录，避免刷屏） */
    private val lastAppInfoLog = java.util.concurrent.atomic.AtomicReference("")

    /** v146：getExternalFilesDir 的诊断计数 */
    @Suppress("UnusedPrivateProperty")
    // 预留/半成品（用户 2026-12-06：暂不清理，等功能完善时再议）
    private val extDirLogSeq = java.util.concurrent.atomic.AtomicInteger()

    /** v147：getDataDir 的诊断计数 */
    private val dataDirLogSeq = java.util.concurrent.atomic.AtomicInteger()

    private fun detachedAppInfoEnabled(): Boolean =
        com.nextvm.core.common.DebugFlags.isOn(
            com.nextvm.core.common.DebugFlags.WEBVIEW_DATA_DIR_FAKE, true
        ) && guestPackageName == "com.sandbox.probe"

    override fun getPackageManager(): PackageManager {
        // Return the real PackageManager — our IPackageManager proxy handles
        // intercepting calls for virtual packages
        return super.getPackageManager()
    }

    // === Database overrides ===

    override fun openOrCreateDatabase(
        name: String,
        mode: Int,
        factory: android.database.sqlite.SQLiteDatabase.CursorFactory?
    ): android.database.sqlite.SQLiteDatabase {
        val dbPath = getDatabasePath(name)
        dbPath.parentFile?.mkdirs()
        return android.database.sqlite.SQLiteDatabase.openOrCreateDatabase(dbPath, factory)
    }

    override fun openOrCreateDatabase(
        name: String,
        mode: Int,
        factory: android.database.sqlite.SQLiteDatabase.CursorFactory?,
        errorHandler: android.database.DatabaseErrorHandler?
    ): android.database.sqlite.SQLiteDatabase {
        val dbPath = getDatabasePath(name)
        dbPath.parentFile?.mkdirs()
        return android.database.sqlite.SQLiteDatabase.openOrCreateDatabase(
            dbPath.absolutePath, factory, errorHandler
        )
    }

    override fun deleteDatabase(name: String): Boolean {
        val dbFile = getDatabasePath(name)
        return dbFile.delete()
    }

    override fun databaseList(): Array<String> {
        val dbDir = sandboxManager.getDatabasesDir(instanceId)
        return dbDir.list() ?: emptyArray()
    }

    override fun fileList(): Array<String> {
        return filesDir.list() ?: emptyArray()
    }

    override fun deleteFile(name: String): Boolean {
        return File(filesDir, name).delete()
    }

    // === Context routing overrides (Task 8) ===

    /**
     * The guest app's Application instance.
     * Must be set after bindApplication() creates the Application.
     *
     * CRITICAL: AndroidX libraries (ProcessLifecycleInitializer, WorkManager, Firebase)
     * cast the result of getApplicationContext() to Application:
     *   (Application) context.getApplicationContext()
     * If we return 'this' (a VirtualContext/ContextWrapper), they get ClassCastException.
     */
    private var guestApplication: android.app.Application? = null

    fun setGuestApplication(application: android.app.Application) {
        guestApplication = application
    }

    override fun getApplicationContext(): Context {
        // Return the guest Application if available — this is what AndroidX expects
        return guestApplication ?: super.getApplicationContext()
    }

    /**
     * When guest app requests its own package context, return self.
     * Otherwise delegate to base for real packages.
     */
    override fun createPackageContext(packageName: String, flags: Int): Context {
        if (packageName == guestPackageName) return this
        return super.createPackageContext(packageName, flags)
    }

    /**
     * Intercept startActivity — tag the intent with our instance info
     * so the ActivityManager proxy can route it correctly.
     */
    override fun startActivity(intent: Intent) {
        // Tag with virtual instance metadata for Binder proxy interception
        intent.putExtra("_nextvm_caller_instance", instanceId)
        intent.putExtra("_nextvm_caller_pkg", guestPackageName)
        super.startActivity(intent)
    }

    override fun startActivity(intent: Intent, options: android.os.Bundle?) {
        intent.putExtra("_nextvm_caller_instance", instanceId)
        intent.putExtra("_nextvm_caller_pkg", guestPackageName)
        super.startActivity(intent, options)
    }

    /**
     * Tag broadcasts with instance info for the BroadcastManager proxy.
     */
    override fun sendBroadcast(intent: Intent) {
        intent.putExtra("_nextvm_caller_instance", instanceId)
        intent.putExtra("_nextvm_caller_pkg", guestPackageName)
        super.sendBroadcast(intent)
    }

    override fun sendBroadcast(intent: Intent, receiverPermission: String?) {
        intent.putExtra("_nextvm_caller_instance", instanceId)
        intent.putExtra("_nextvm_caller_pkg", guestPackageName)
        super.sendBroadcast(intent, receiverPermission)
    }

    /**
     * Tag service starts with instance info for ServiceLifecycleManager proxy.
     */
    override fun startService(intent: Intent): ComponentName? {
        intent.putExtra("_nextvm_caller_instance", instanceId)
        intent.putExtra("_nextvm_caller_pkg", guestPackageName)
        return super.startService(intent)
    }

    override fun stopService(intent: Intent): Boolean {
        intent.putExtra("_nextvm_caller_instance", instanceId)
        intent.putExtra("_nextvm_caller_pkg", guestPackageName)
        return super.stopService(intent)
    }

    // === bindService interception ===
    // Without this override, DynamiteModule-loaded GMS code (Firebase measurement,
    // analytics, etc.) calling context.bindService() bypasses our proxy layer.
    // The ServiceConnection receives an unproxied raw GMS binder, and subsequent
    // transact() calls fail because GMS sees guest pkg name but host UID.

    /**
     * Optional interceptor for wrapping binders received from service connections.
     * Set by VirtualEngine to wrap GMS binders in GmsBinderProxy.
     */
    private var binderInterceptor: ((ComponentName?, IBinder, Intent?) -> IBinder)? = null

    fun setBinderInterceptor(interceptor: (ComponentName?, IBinder, Intent?) -> IBinder) {
        binderInterceptor = interceptor
    }

    override fun bindService(intent: Intent, conn: ServiceConnection, flags: Int): Boolean {
        intent.putExtra("_nextvm_caller_instance", instanceId)
        intent.putExtra("_nextvm_caller_pkg", guestPackageName)
        val wrappedConn = wrapServiceConnection(conn, intent)
        return super.bindService(intent, wrappedConn, flags)
    }

    override fun unbindService(conn: ServiceConnection) {
        // Unbind the wrapper if we wrapped it, otherwise pass through
        val wrapper = activeConnections.remove(conn)
        super.unbindService(wrapper ?: conn)
    }

    // Map original → wrapper so unbindService can find the right one
    private val activeConnections = java.util.concurrent.ConcurrentHashMap<ServiceConnection, ServiceConnection>()

    private fun wrapServiceConnection(original: ServiceConnection, intent: Intent): ServiceConnection {
        val interceptor = binderInterceptor ?: return original
        val intentCopy = Intent(intent) // snapshot the intent for later identification
        val wrapper = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                if (service != null) {
                    try {
                        val proxied = interceptor(name, service, intentCopy)
                        original.onServiceConnected(name, proxied)
                    } catch (e: Exception) {
                        Timber.tag("VCtx").w(e, "Binder interceptor failed, delivering raw binder")
                        original.onServiceConnected(name, service)
                    }
                } else {
                    original.onServiceConnected(name, service)
                }
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                original.onServiceDisconnected(name)
            }
        }
        activeConnections[original] = wrapper
        return wrapper
    }

    /**
     * Register broadcast receiver — tag with instance info.
     */
    override fun registerReceiver(
        receiver: BroadcastReceiver?,
        filter: IntentFilter
    ): Intent? {
        return super.registerReceiver(receiver, filter)
    }

    override fun registerReceiver(
        receiver: BroadcastReceiver?,
        filter: IntentFilter,
        flags: Int
    ): Intent? {
        return super.registerReceiver(receiver, filter, flags)
    }

    /**
     * System service requests are routed through our override above (getSystemService).
     * The SystemServiceProxyManager has already hooked the service manager
     * singletons, so most services are automatically proxied.
     */

    /**
     * Return a ClassLoader hint. If a guest-specific ClassLoader is set,
     * return it; otherwise fall back to the base ClassLoader.
     */
    private var guestClassLoader: ClassLoader? = null

    fun setGuestClassLoader(classLoader: ClassLoader) {
        guestClassLoader = classLoader
    }

    override fun getClassLoader(): ClassLoader {
        return guestClassLoader ?: super.getClassLoader()
    }

    // === Guest Resources support ===
    // When a guest app calls context.getString(R.string.foo) or context.getResources(),
    // it must resolve resource IDs from the GUEST APK, not the host's. Without this
    // override, resource IDs like 0x7f120025 are looked up in the HOST's resource table,
    // causing Resources$NotFoundException.

    private var guestResources: android.content.res.Resources? = null
    private var guestTheme: android.content.res.Resources.Theme? = null

    /**
     * Set the guest app's Resources object created from the guest APK.
     * Must be called before any code in the guest app tries to load resources.
     */
    fun setGuestResources(resources: android.content.res.Resources) {
        guestResources = resources
        // Invalidate cached theme so it gets re-created with guest resources
        guestTheme = null
    }

    override fun getResources(): android.content.res.Resources {
        return guestResources ?: super.getResources()
    }

    override fun getAssets(): android.content.res.AssetManager {
        return guestResources?.assets ?: super.getAssets()
    }

    override fun getTheme(): android.content.res.Resources.Theme {
        val res = guestResources ?: return super.getTheme()
        if (guestTheme == null) {
            guestTheme = res.newTheme().apply {
                // Apply the default system theme as a base
                try {
                    setTo(super.getTheme())
                } catch (_: Exception) { /* ignore if super theme is incompatible */ }
            }
        }
        return guestTheme!!
    }
}

/**
 * 内容目录是否用合成路径（`contentDir` 的唯一判据）。
 *
 * 抽成包级纯函数的原因：`VirtualContext` 需要 Android 运行时才能构造，
 * 而"白名单/豁免是否生效"必须能在纯 JVM 里自动化验证。
 * 说明见 docs/代码镜像/core/sandbox/VirtualContext.md
 */
internal fun shouldUseSyntheticContent(
    pathFidelity: Boolean,
    contentPathsUseReal: Boolean,
): Boolean = pathFidelity && !contentPathsUseReal

/**
 * **元数据**路径（`getDataDir()` / `ApplicationInfo` 的 dataDir/sourceDir/…）是否用合成路径。
 *
 * 与 [shouldUseSyntheticContent] 的区别：**不受 `contentPathsUseReal` 影响**。
 * 原因：内容目录用真路径是为了让 WebView 的 isolated 进程读到文件；
 * 而元数据是反双开检测最常看的地方，必须继续伪装。
 */
internal fun shouldUseSyntheticMetadata(
    pathFidelity: Boolean,
    detachedAppInfo: Boolean = false,
): Boolean = pathFidelity || detachedAppInfo
