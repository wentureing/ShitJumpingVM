package com.nextvm.core.virtualization.guestapp

import android.app.Application
import android.app.Instrumentation
import android.content.Context
import android.os.Bundle
import com.nextvm.core.common.DebugFlags
import com.nextvm.core.common.DebugTrace
import com.nextvm.core.common.findField
import com.nextvm.core.hook.NativeHookBridge
import com.nextvm.core.sandbox.SandboxManager
import com.nextvm.core.systemserviceproxy.resource.VirtualResourceManager
import com.nextvm.core.virtualization.diagnostics.ContainerEvidence
import com.nextvm.core.virtualization.diagnostics.fieldOf
import com.nextvm.core.virtualization.diagnostics.dump.GuestStackDumps
import com.nextvm.core.virtualization.diagnostics.probe.PluginProbes
import com.nextvm.core.virtualization.diagnostics.probe.SecNeoLoadProbe
import com.nextvm.core.virtualization.diagnostics.trace.HijackTrace
import com.nextvm.core.virtualization.diagnostics.trace.InitTrace
import com.nextvm.core.virtualization.diagnostics.breadcrumb.GuestBreadcrumb
import com.nextvm.core.virtualization.webview.WebViewWatch
import com.nextvm.core.virtualization.guestapp.startup.ActivityThreadApplicationPatch
import com.nextvm.core.virtualization.guestapp.startup.GuestBindBackgroundTasks
import com.nextvm.core.virtualization.guestapp.startup.GuestDiagnosticsRegistration
import timber.log.Timber

/**
 * guest 进程里的 bind 编排：镜像 `ActivityThread.handleBindApplication()` 的步骤顺序。
 * 说明：docs/代码镜像/core/virtualization/guestapp/GuestApplicationBinder.md
 */
class GuestApplicationBinder(
    private val resourceManager: VirtualResourceManager,
    private val nativeHookBridge: NativeHookBridge,
    private val sandboxManager: SandboxManager,
    private val registry: ApplicationRegistry,
    private val creator: GuestApplicationCreator,
) {

    companion object {
        private const val TAG = "VAppLifecycle"
    }

    /**
     * Full bind-application flow — mirrors ActivityThread.handleBindApplication().
     *
     * Order (from real Android source):
     *   1. Set up ApplicationInfo
     *   2. Create ClassLoader (already done by VirtualEngine)
     *   3. Set up Resources (handled by VirtualResourceManager)
     *   4. Create Instrumentation
     *   5. Create Application instance via AppComponentFactory or reflection
     *   6. Install ContentProviders (BEFORE onCreate!)
     *   7. Call Instrumentation.callApplicationOnCreate()
     *
     * @param instanceId Unique instance identifier
     * @param packageName Guest app package name
     * @param applicationClassName Fully qualified Application class (null = android.app.Application)
     * @param apkPath Path to the guest APK
     * @param classLoader DexClassLoader for the guest app
     * @param virtualContext Sandboxed context wrapping the guest identity
     * @param providerNames List of ContentProvider class names to initialize
     * @param providerAuthorities Map of provider class name -> authority string
     * @return The created Application or null on failure
     */
    fun bindApplication(
        instanceId: String,
        packageName: String,
        applicationClassName: String?,
        apkPath: String,
        classLoader: ClassLoader,
        virtualContext: Context,
        providerNames: List<String> = emptyList(),
        providerAuthorities: Map<String, String> = emptyMap(),
        providerMetaData: Map<String, Bundle> = emptyMap(),
        frameworkLoadedApk: Any? = null
    ): Application? {
        // v145：guest 进程在这里能拿到可靠可写的 Context（VirtualContext → 沙箱 files），
        // 补一次调试初始化。initNativeHooks 那处传的 context 可能为 null
        // （getOrCreateClassLoader 调用），否则 guest 侧永远没有 debug-trace.log。
        DebugFlags.init(virtualContext)
        DebugTrace.event(
            "bindApplication", "enter pkg=$packageName instance=$instanceId"
        )

        // Check if already bound
        val existing = registry.get(instanceId)
        if (existing != null && ApplicationRegistry.isReusable(existing.state)) {
            Timber.tag(TAG).d("Application already bound for $instanceId, returning existing")
            DebugTrace.event(
                "bindApplication", "already bound, return existing"
            )
            return existing.application
        }

        Timber.tag(TAG).i("bindApplication: $packageName ($instanceId)")
        Timber.tag(TAG).d("  applicationClass: ${applicationClassName ?: "android.app.Application"}")
        Timber.tag(TAG).d("  providers: ${providerNames.size}")
        GuestBreadcrumb.begin(packageName)
        GuestBreadcrumb.log("bind start instance=$instanceId appClass=" +
            (applicationClassName ?: "android.app.Application") +
            " providers=" + providerNames.size +
            " frameworkLoadedApk=" + (frameworkLoadedApk != null))
        // v47: start the WebView witness HERE, at bind entry — v46
        // started it at bind complete and missed the guest startup
        // band where the early WebView touch lives (fork+1.3s).
        // virtualContext.filesDir is the guest files dir. The
        // bind-complete schedule() calls below become no-ops.
        WebViewWatch.schedule(packageName, virtualContext.filesDir)

        // v155: init-time method trace, CM-gated, once per process.
        // Starts at bind entry (before the framework bind creates
        // the Application), so Application.onCreate + provider init
        // + SDK inits are inside the window. Full tracing (v153's
        // 1ms sampling froze the guest — reverted), 64MB buffer,
        // 20s delayed stop. After
        // stop, a background filter pass extracts only
        // device-identity reads into v155-init-filtered.log, so
        // the small file — not the 64MB trace — is what gets
        // pulled. The full trace stays on-device as backup. A
        // failed start/stop/filter never touches the bind.
        if (packageName == "com.greenpoint.android.mc10086.activity") {
            InitTrace.startInit()
        }

        var legacyPrevInstr: Instrumentation? = null
        try {
            // B2: framework-native bind — when a framework LoadedApk is
            // available for this guest, the Application is created and
            // attached by the framework itself instead of being
            // hand-assembled onto the host's (patched) LoadedApk.
            if (frameworkLoadedApk != null) {
                val fwApp = bindViaFrameworkLoadedApk(
                    instanceId = instanceId,
                    packageName = packageName,
                    loadedApk = frameworkLoadedApk,
                    virtualContext = virtualContext,
                    providerNames = providerNames,
                    providerAuthorities = providerAuthorities,
                    providerMetaData = providerMetaData
                )
                if (fwApp != null) {
                    GuestBreadcrumb.attachFile(fwApp.filesDir)
                    // v138-appctx：必须早于 registerBreadcrumbCallbacks —— 那里的
                    // WebViewWarmup 会主动预热 WebViewFactory，provider 一旦初始化，
                    // 它看到的 context 就固化了。
                    patchActivityThreadApplication(fwApp, instanceId, packageName)
                    // v142：规则注册点与生效进程不一致的修复 —— guest 进程补注册
                    registerGuestRedirections(fwApp, instanceId, packageName)
                    // v144：预建目录树，消除启动早期的懒创建竞态
                    sandboxManager.ensureAppDirsReady(instanceId, packageName)
                    // v143：假 dataDir（白名单 + 开关），必须早于 WebViewWarmup
                    patchFrameworkDataDir(fwApp, packageName)
                    registerBreadcrumbCallbacks(fwApp)
                    GuestBreadcrumb.log("bind complete (framework path)")
                    // v146：把 native 侧 Java I/O 统计落盘（guest 的 native 日志会被吞）
                    DebugTrace.event(
                        "javaIo",
                        "stats after bind: " + (com.nextvm.core.hook.JavaIoHooks.stats() ?: "n/a")
                    )
                    // v148：最近「失败 / 发生翻译」的 open|access 明细
                    DebugTrace.event(
                        "javaIo",
                        "recent opens after bind:\n" +
                            (com.nextvm.core.hook.JavaIoHooks.recent() ?: "n/a")
                    )
                    // 关键过程统计（插桩）：GOT patch / 延迟 patch / /proc spoof 计数
                    DebugTrace.event(
                        "native",
                        "hook stats: " + nativeHookBridge.hookStats()
                    )
                    // 容器侧证据快照：bind 后一次写全（探针报告的对照物）
                    val fwStats = nativeHookBridge.hookStats()
                    ContainerEvidence.writeOnce(
                        filesDir = fwApp.filesDir,
                        packageName = packageName,
                        instanceId = instanceId,
                        nativeHookStats = fwStats,
                    )
                    scheduleGuestStackDumps(packageName)
                    scheduleHijackTrace(packageName)
                    GuestBindBackgroundTasks.scheduleObservers(packageName, fwApp.filesDir)
                    return fwApp
                }
                GuestBreadcrumb.log("framework path returned null, falling back to legacy bind")
                // fall through to the legacy bind path
            }

            // Step 1: Prepare ApplicationInfo on the virtual context
            val appInfo = creator.buildApplicationInfo(packageName, apkPath, virtualContext)

            // Step 2: Create Application instance
            val application = creator.createApplication(
                instanceId = instanceId,
                packageName = packageName,
                applicationClassName = applicationClassName,
                classLoader = classLoader,
                virtualContext = virtualContext,
                appInfo = appInfo
            ) ?: return null

            // Step 3: Create ApplicationRecord
            val record = ApplicationRecord(
                instanceId = instanceId,
                packageName = packageName,
                application = application,
                classLoader = classLoader,
                applicationClassName = applicationClassName
            )
            registry.put(record)

            // Step 3.5: Set the guest Application on VirtualContext so that
            // getApplicationContext() returns the real Application instance.
            // This is CRITICAL for AndroidX libraries (ProcessLifecycleInitializer,
            // WorkManager, Firebase) which cast getApplicationContext() to Application.
            if (virtualContext is com.nextvm.core.sandbox.VirtualContext) {
                virtualContext.setGuestApplication(application)
            }

            // Step 4: Attach base context
            // v35: same stock-init cover as the framework path —
            // hijack's initailise runs inside this attach.
            legacyPrevInstr = swapInStockInstrumentation(packageName)
            GuestBreadcrumb.log("legacy attachBaseContext enter")
            creator.attachBaseContext(application, virtualContext)
            GuestBreadcrumb.log("legacy attachBaseContext exit")
            record.state = ApplicationState.ATTACHED
            Timber.tag(TAG).d("Application.attachBaseContext() complete")

            // legacy 的 Application 是反射 new 的，不在 ActivityThread.mAllApplications 里
            // （framework 路径由 makeApplication 自动 add）。
            addToAllApplications(application, instanceId)

            // Step 4.5: Patch LoadedApk.mApplication to the guest Application.
            // ContextImpl.getApplicationContext() returns LoadedApk.getApplication()
            // which normally returns the HOST Application. By patching mApplication,
            // even code that bypasses our ContextWrapper chain (e.g., framework-internal
            // calls to ContextImpl directly) will get the guest Application.
            creator.patchLoadedApkApplication(virtualContext, application)

            // Step 5: Install ContentProviders BEFORE Application.onCreate()
            // This is critical — AndroidX Startup, WorkManager, Firebase all use
            // ContentProviders that must be initialized before the Application.
            if (providerNames.isNotEmpty()) {
                creator.initContentProviders(
                    instanceId = instanceId,
                    providers = providerNames,
                    authorities = providerAuthorities,
                    classLoader = classLoader,
                    virtualContext = virtualContext,
                    application = application,
                    providerMetaData = providerMetaData
                )
                record.state = ApplicationState.PROVIDERS_INSTALLED
                Timber.tag(TAG).d("ContentProviders installed: ${providerNames.size}")
            }

            // Step 6: Call Application.onCreate()
            creator.callApplicationOnCreate(application)
            PluginProbes.probePluginLoaderState(application, record)
            record.state = ApplicationState.RUNNING
            Timber.tag(TAG).i("Application.onCreate() complete for $packageName")
            restoreInstrumentation(legacyPrevInstr)

            GuestBreadcrumb.attachFile(application.filesDir)
            // v138-appctx：同上，必须早于 registerBreadcrumbCallbacks（WebViewWarmup 会预热）
            patchActivityThreadApplication(application, instanceId, packageName)
            // v142：同上
            registerGuestRedirections(application, instanceId, packageName)
            sandboxManager.ensureAppDirsReady(instanceId, packageName)
            patchFrameworkDataDir(application, packageName)
            registerBreadcrumbCallbacks(application)
            GuestBreadcrumb.log("bind complete (legacy path)")
            scheduleGuestStackDumps(packageName)
            scheduleHijackTrace(packageName)
            GuestBindBackgroundTasks.scheduleObservers(packageName, application.filesDir)
            // 关键过程统计（插桩）：legacy 路径同样落一份，便于两条路径对比
            DebugTrace.event(
                "native",
                "hook stats: " + nativeHookBridge.hookStats()
            )
            // 容器侧证据快照（legacy 路径）：与 framework 路径同样的内容
            val legacyStats = nativeHookBridge.hookStats()
            ContainerEvidence.writeOnce(
                filesDir = application.filesDir,
                packageName = packageName,
                instanceId = instanceId,
                nativeHookStats = legacyStats,
            )
            return application
        } catch (e: Exception) {
            restoreInstrumentation(legacyPrevInstr)
            GuestBreadcrumb.logThrowable("bind FAILED (legacy/framework outer catch)", e)
            Timber.tag(TAG).e(e, "Failed to bind application for $packageName ($instanceId)")
            registry.remove(instanceId)
            return null
        }
    }

    /** 诊断装配与生命周期回调的细节见 `startup/GuestDiagnosticsRegistration.kt`。 */
    private fun registerBreadcrumbCallbacks(app: Application) =
        GuestDiagnosticsRegistration.install(
            app = app,
            nativeHookBridge = nativeHookBridge,
            startWatchdog = { startWatchdog() },
            existingRecord = { target -> registry.getByApplication(target) },
        )

    /** 栈转储的调度与节奏见 `diag/dump/GuestStackDumps.kt`。 */
    private fun scheduleGuestStackDumps(packageName: String) =
        GuestStackDumps.schedule(packageName)

    // ==================== v35: stock-init experiment ====================
    // v34 only removed the hijack proxy AFTER bind; it never changed
    // what the proxy wrapped. On a real device ActivityThread's
    // instrumentation is a stock android.app.Instrumentation, so
    // hijack's ProxyInstrumentation classifies its ori as type 1
    // ("not hijacked"). In the sandbox it wraps the engine's
    // NextVmInstrumentation (type 0) and any verdict latched at
    // ProxyInstrumentation.<init> / register time — during
    // App.attachBaseContext, long before any post-bind unwrap — is
    // already fixed. v35 therefore swaps a stock Instrumentation into
    // ActivityThread.mInstrumentation for the whole guest early-init
    // window (attachBaseContext -> ContentProviders ->
    // Application.onCreate) and restores the previous instance
    // afterwards: NextVmInstrumentation is load-bearing for activity
    // creation (newActivity classloader resolution, pre-create
    // injection), so it cannot stay replaced — but the classification
    // moment and everything guest init reads from ActivityThread see
    // the faithful real-device configuration. Validity check built
    // in: at restore time AT is expected to hold hijack's
    // ProxyInstrumentation (registerContext wrapped the stock
    // instance); the sampler then reads oriInstrumentation /
    // oriClassType from ProxyInstrumentation.instance — expect
    // android.app.Instrumentation / 1 (v33/v34 read
    // NextVmInstrumentation / 0). Unicom only.

    @Volatile private var stockInitExperiment = false
    @Volatile private var stockInitNote = "not-run"

    // v36: both discriminating mutations are concluded experiments
    // (v34 unwrap: falsified launch50; v35 stock-init: falsified
    // launch52). v36 is observe-only — a clean baseline plus the
    // breadcrumb — so both default OFF. Flip the const to re-run one.
    private val STOCK_INIT_ENABLED = false
    private val UNWRAP_ENABLED = false

    private fun swapInStockInstrumentation(packageName: String): Instrumentation? {
        if (!STOCK_INIT_ENABLED) {
            stockInitNote = "disabled (v36 observe-only baseline)"
            return null
        }
        if (packageName != "com.sinovatech.unicom.ui") return null
        return try {
            val atCls = Class.forName("android.app.ActivityThread")
            val at = atCls.getMethod("currentActivityThread").invoke(null)
                ?: return null
            val f = fieldOf(atCls, "mInstrumentation")
            val prev = f.get(at) as? Instrumentation
            f.set(at, Instrumentation())
            stockInitExperiment = true
            stockInitNote = "swapped prev=" + (prev?.javaClass?.name ?: "null") +
                " -> android.app.Instrumentation (stock)"
            Timber.tag("HijackTrace").i("v35 stock-init: %s", stockInitNote)
            prev
        } catch (e: Throwable) {
            stockInitNote = "swap FAILED <" + e.javaClass.simpleName + "> " + e.message
            Timber.tag("HijackTrace").w("v35 stock-init: %s", stockInitNote)
            null
        }
    }

    private fun restoreInstrumentation(prev: Instrumentation?) {
        if (prev == null) return
        try {
            val atCls = Class.forName("android.app.ActivityThread")
            val at = atCls.getMethod("currentActivityThread").invoke(null)
                ?: return
            val f = fieldOf(atCls, "mInstrumentation")
            val during = f.get(at)
            f.set(at, prev)
            stockInitNote += "; at restore AT was " +
                (during?.javaClass?.name ?: "null") + ", prev restored"
            Timber.tag("HijackTrace").i(
                "v35 stock-init restore: AT during init=%s",
                during?.javaClass?.name)
        } catch (e: Throwable) {
            stockInitNote += "; restore FAILED <" + e.javaClass.simpleName + ">"
        }
    }

    /** 壳追踪的采样节奏见 `diag/trace/HijackTrace.kt`。 */
    private fun scheduleHijackTrace(packageName: String) =
        HijackTrace.schedule(packageName, stockInitNote, stockInitExperiment, UNWRAP_ENABLED)

    /**
     * v142：在 **guest 进程** 里注册本实例的路径重定向规则。
     *
     * 为什么需要：规则目前只在 `VirtualEngine.launch()`（**主进程**）注册，而
     * `NativeHookBridge` 的规则表是**进程级**的（@Singleton，每进程一份）。
     * 探针实测（v141-javaio.log）：guest 进程 `rules=0` —— 所以即使 Java 层 hook
     * 装成功（installed=true），翻译也永远命中不了任何规则。
     *
     * 这是「Java 层重定向装上但无效」的直接原因，也是路径机制里一处真正的架构缺口：
     * 规则的注册点与生效进程不一致。
     */
    private fun registerGuestRedirections(
        application: Application,
        instanceId: String,
        guestPkg: String
    ) {
        try {
            if (!DebugFlags.isOn(DebugFlags.GUEST_REDIRECT, true)) {
                GuestBreadcrumb.log("v142-redirect skipped by debug.nextvm.guestRedirect=0")
                DebugTrace.event("v142", "SKIPPED by flag")
                return
            }
            val appDir = application.filesDir?.parentFile
            if (appDir == null) {
                GuestBreadcrumb.log("v142-redirect skip: filesDir=null")
                DebugTrace.fail("v142", "filesDir=null")
                return
            }
            val sdcardDir = java.io.File(appDir, "sdcard")
            nativeHookBridge.setupExternalStorageRedirections(
                instanceId, sdcardDir.absolutePath
            )
            nativeHookBridge.setupAppRedirections(
                guestPkg, instanceId, appDir.absolutePath
            )
            // G3：把库级白名单下发给 native（绑定 same-guest 作用域；默认值见 LibAllowDefaults）
            nativeHookBridge.setupLibAllow()
            // 诊断路径前缀（永不翻译）：日志/诊断文件不受任何路径规则影响
            nativeHookBridge.setupDiagRoots()
            // T-3：同时把期望落进 guest 的 files/，供探针 H2 读取比对（只写文件，不改行为）
            runCatching {
                val expect = java.io.File(appDir, "files")
                expect.mkdirs()
                java.io.File(expect, "lib-allow.json").writeText(
                    org.json.JSONObject()
                        .put(
                            "pkgAllow",
                            com.nextvm.core.hook.LibAllowDefaults.PKG_ALLOW.joinToString(",")
                        )
                        .put(
                            "libAllow",
                            com.nextvm.core.hook.LibAllowDefaults.LIB_ALLOW.joinToString(",")
                        )
                        .put(
                            "symAllow",
                            com.nextvm.core.hook.LibAllowDefaults.SYM_ALLOW.joinToString(",")
                        )
                        .toString()
                )
            }.onFailure {
                DebugTrace.fail("t3-lib-allow", "write lib-allow.json", it)
            }
            DebugTrace.event(
                "v142",
                "registered rules=" + nativeHookBridge.getPathRedirectSnapshot().size +
                    " appDir=" + appDir.absolutePath + " sdcard=" + sdcardDir.absolutePath
            )
            GuestBreadcrumb.log(
                "v142-redirect registered rules=" +
                    nativeHookBridge.getPathRedirectSnapshot().size +
                    " appDir=" + appDir.absolutePath +
                    " sdcard=" + sdcardDir.absolutePath
            )
        } catch (t: Throwable) {
            GuestBreadcrumb.log(
                "v142-redirect FAILED: " + t.javaClass.simpleName + ": " + t.message
            )
        }
    }

    /**
     * v143：把 LoadedApk 的 dataDir 注入为 guest **官方路径**（`/data/user/0/<guest>`）。
     *
     * 目的：让 WebView 认为 `file://` 的文件**不在自己的 dataDir 内**，从而不落进
     * 「dataDir 内文件走特殊 MIME 分支」，改用标准 `FileURLLoader`（按扩展名判 MIME）。
     *
     * 两个前提（都已具备）：
     *   1. `VirtualContext.getApplicationInfo()` 对该 guest 返回**副本**（否则会把本方法
     *      注入的值原地改回沙箱路径 —— v140 之前实测过）；
     *   2. `/data/user/0/<guest>/` → 沙箱 的重定向规则已在本进程注册（v142 的 11 条规则）。
     *
     * 影响面：白名单（先只 `com.sandbox.probe`）+ 开关 `nextvm.webviewDataDirFake`。
     */
    private fun patchFrameworkDataDir(
        application: Application,
        guestPkg: String
    ) {
        try {
            val enabled = DebugFlags.isOn(DebugFlags.WEBVIEW_DATA_DIR_FAKE, true)
            if (!enabled) {
                GuestBreadcrumb.log("v143-datadir disabled by debug.nextvm.webviewDataDirFake=0")
                DebugTrace.event("v143", "SKIPPED by flag")
                return
            }
            if (guestPkg != "com.sandbox.probe") {
                GuestBreadcrumb.log("v143-datadir skip (whitelist) pkg=" + guestPkg)
                DebugTrace.detail("v143", "skip whitelist pkg=$guestPkg")
                return
            }
            val fake = com.nextvm.core.model.VirtualConstants.syntheticDataDir(guestPkg)
            val loadedApk = try {
                fieldOf(application.javaClass, "mLoadedApk").get(application)
            } catch (_: Throwable) {
                null
            }
            if (loadedApk == null) {
                GuestBreadcrumb.log("v143-datadir FAIL: mLoadedApk=null")
                return
            }
            val parts = StringBuilder()
            try {
                val ai = fieldOf(loadedApk.javaClass, "mApplicationInfo")
                    .get(loadedApk) as? android.content.pm.ApplicationInfo
                if (ai != null) {
                    val before = ai.dataDir
                    ai.dataDir = fake
                    parts.append(" appInfo ").append(before).append(" -> ").append(ai.dataDir)
                }
            } catch (t: Throwable) {
                parts.append(" appInfo:").append(t.javaClass.simpleName)
            }
            try {
                fieldOf(loadedApk.javaClass, "mDataDir").set(loadedApk, fake)
                parts.append(" ; mDataDir -> ").append(fake)
            } catch (t: Throwable) {
                parts.append(" ; mDataDir:").append(t.javaClass.simpleName)
            }
            DebugTrace.event("v143", "datadir pkg=" + guestPkg + parts)
            GuestBreadcrumb.log("v143-datadir pkg=" + guestPkg + parts)
        } catch (t: Throwable) {
            GuestBreadcrumb.log(
                "v143-datadir FAILED: " + t.javaClass.simpleName + ": " + t.message
            )
        }
    }

    /**
     * 把 legacy 路径反射创建的 guest Application 补进 `ActivityThread.mAllApplications`。
     * 框架路径无需此步（AOSP 的 `LoadedApk.makeApplication` 已 add）。
     */
    private fun addToAllApplications(application: Application, instanceId: String) {
        try {
            val atClass = Class.forName("android.app.ActivityThread")
            val thread = atClass.getMethod("currentActivityThread").invoke(null) ?: run {
                GuestBreadcrumb.log("mAllApps SKIP no-thread $instanceId")
                return
            }
            val f = atClass.getDeclaredField("mAllApplications")
            f.isAccessible = true
            @Suppress("UNCHECKED_CAST")
            val list = f.get(thread) as? MutableList<Application> ?: run {
                GuestBreadcrumb.log("mAllApps SKIP not-a-list $instanceId")
                return
            }
            if (list.any { it === application }) {
                GuestBreadcrumb.log("mAllApps SKIP already-present $instanceId")
                return
            }
            list.add(application)
            GuestBreadcrumb.log("mAllApps ADD $instanceId app=${application.javaClass.name} size=${list.size}")
        } catch (t: Throwable) {
            GuestBreadcrumb.log("mAllApps FAILED $instanceId: ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    private fun patchActivityThreadApplication(
        application: Application,
        instanceId: String,
        packageName: String,
    ): Unit {
        ActivityThreadApplicationPatch.apply(application)
        // Application.mBase 也要换成 VirtualContext：否则 application.getPackageName()
        // 返回宿主（SDK 的 getApplicationContext().getPackageName() 会拿到 com.nextvm.app）。
        ActivityThreadApplicationPatch.wrapBaseContext(
            application = application,
            instanceId = instanceId,
            packageName = packageName,
            sandboxManager = sandboxManager,
        )
    }

    /**
     * Framework-native bind (B2): build the guest's app ContextImpl
     * from its framework LoadedApk and let LoadedApk.makeApplication()
     * create + attach the Application — the same construction a real
     * app goes through in ActivityThread.handleBindApplication().
     *
     * The legacy path instead instantiates the Application by
     * reflection and attaches it to a VirtualContext whose underlying
     * LoadedApk is the HOST's (with guest paths patched into it). Any
     * code inspecting the Application's LoadedApk/ContextImpl object
     * graph (packers do) sees the seam. Here mLoadedApk, the resources,
     * the data dirs and the class loader are all genuinely the guest's
     * own framework objects.
     *
     * Providers and onCreate keep the same ordering as the legacy path.
     * Returns null if the framework construction fails; the caller
     * then falls back to the legacy bind.
     */
    private fun bindViaFrameworkLoadedApk(
        instanceId: String,
        packageName: String,
        loadedApk: Any,
        virtualContext: Context,
        providerNames: List<String>,
        providerAuthorities: Map<String, String>,
        providerMetaData: Map<String, Bundle> = emptyMap()
    ): Application? {
        var prevInstr: Instrumentation? = null
        return try {
            val atClass = Class.forName("android.app.ActivityThread")
            val activityThread = atClass.getMethod("currentActivityThread").invoke(null)
                ?: return null
            val loadedApkClass = Class.forName("android.app.LoadedApk")

            // Identity toward the real system must be the HOST's.
            // The framework LoadedApk carries the guest package in
            // mPackageName, and every ContextImpl created from it
            // derives mOpPackageName + mAttributionSource from that
            // field — so the guest's first Settings/DeviceConfig
            // provider call reaches the system with the guest package
            // as calling identity and dies on
            // AppOpsManager.checkPackage (guest pkg does not belong
            // to the host uid) with a SecurityException. Mirror the
            // LoadedApk-clone path's defense (see ActivityThreadHook):
            // patch mPackageName to the host package BEFORE any
            // ContextImpl is created from this LoadedApk. The
            // LoadedApk stays registered under the guest name in
            // ActivityThread.mPackages, and guest code keeps seeing
            // the guest package through the VirtualContext wrapper.
            val hostPkg = (virtualContext as? android.content.ContextWrapper)
                ?.baseContext?.packageName
                ?: runCatching {
                    atClass.getMethod("currentApplication").invoke(null)
                        as? Application
                }.getOrNull()?.packageName
            if (hostPkg != null && hostPkg != packageName) {
                runCatching {
                    val pkgField = loadedApkClass.getDeclaredField("mPackageName")
                    pkgField.isAccessible = true
                    pkgField.set(loadedApk, hostPkg)
                    Timber.tag(TAG).i(
                        "Patched framework LoadedApk mPackageName " +
                            "$packageName -> $hostPkg (system-facing identity)"
                    )
                }.onFailure {
                    Timber.tag(TAG).w(it, "Failed to patch LoadedApk mPackageName")
                }
            }

            val contextImplClass = Class.forName("android.app.ContextImpl")
            val createAppContext = contextImplClass.getDeclaredMethod(
                "createAppContext", atClass, loadedApkClass
            )
            createAppContext.isAccessible = true
            val appContext = createAppContext.invoke(null, activityThread, loadedApk) as Context
            val guestResources = (virtualContext as? com.nextvm.core.sandbox.VirtualContext)
                ?.resources
            if (guestResources != null) {
                val before = appContext.resources
                if (guestResources !== before) {
                    resourceManager.injectResourcesIntoContext(appContext, guestResources)
                }
                // Keep the framework registry pointing at the same guest resource
                // object. This covers ContextImpls created after Application attach.
                resourceManager.injectResourcesIntoActivityThread(packageName, guestResources)
            }

            val guestClassLoader = loadedApkClass.getMethod("getClassLoader")
                .invoke(loadedApk) as? ClassLoader ?: return null

            // Same CheckJNI guard as the legacy attach path.
            creator.disableCheckJniForGuest()

            // v35: cover the guest early-init window with a stock
            // Instrumentation (see swapInStockInstrumentation). The
            // window runs from here (makeApplication triggers
            // App.attachBaseContext, where hijack's initailise reads
            // AT.mInstrumentation) through initContentProviders and
            // callApplicationOnCreate below; restored after that.
            prevInstr = swapInStockInstrumentation(packageName)

            GuestBreadcrumb.log("framework makeApplication enter")
            GuestBreadcrumb.log("framework bind identity " + loadedApkWitness(loadedApk))
            // secneo 加固调查（v53–v63）：默认关。开法 setprop debug.nextvm.secNeoProbe 1
            if (DebugFlags.isOn(DebugFlags.SEC_NEO_PROBE, false)) {
                SecNeoLoadProbe.run(packageName, loadedApk, guestClassLoader)
            }
            val application = try {
                loadedApkClass.getMethod(
                    "makeApplication",
                    Boolean::class.javaPrimitiveType,
                    Instrumentation::class.java
                ).invoke(loadedApk, false, null) as? Application
            } catch (e: NoSuchMethodException) {
                loadedApkClass.getMethod(
                    "makeApplicationInner",
                    Boolean::class.javaPrimitiveType,
                    Instrumentation::class.java,
                    Boolean::class.javaPrimitiveType
                ).invoke(loadedApk, false, null, false) as? Application
            }
            if (application == null) {
                GuestBreadcrumb.log("framework makeApplication returned null")
                restoreInstrumentation(prevInstr)
                return null
            }
            GuestBreadcrumb.log("framework makeApplication exit app=" +
                application.javaClass.name)

            // LoadedApk.makeApplication() creates and attaches the guest Application.
            // Rebind its actual base Context as well; otherwise Application code can
            // retain a framework-created ContextImpl with host resources.
            if (guestResources != null) {
                application.baseContext?.let { base ->
                    resourceManager.injectResourcesIntoContext(base, guestResources)
                }
            }

            // wrap Application.mBase；必须在下方的 initContentProviders 与
            // callApplicationOnCreate 之前（Provider.getContext() == Application）。
            // 详见 docs/代码镜像/.../ActivityThreadApplicationPatch.md 「约束与坑」。
            ActivityThreadApplicationPatch.wrapBaseContext(
                application = application,
                instanceId = instanceId,
                packageName = packageName,
                sandboxManager = sandboxManager,
            )

            val record = ApplicationRecord(
                instanceId = instanceId,
                packageName = packageName,
                application = application,
                classLoader = guestClassLoader,
                applicationClassName = application.javaClass.name
            )
            registry.put(record)

            if (virtualContext is com.nextvm.core.sandbox.VirtualContext) {
                virtualContext.setGuestApplication(application)
            }
            record.state = ApplicationState.ATTACHED

            if (providerNames.isNotEmpty()) {
                creator.initContentProviders(
                    instanceId = instanceId,
                    providers = providerNames,
                    authorities = providerAuthorities,
                    classLoader = guestClassLoader,
                    virtualContext = appContext,
                    application = application,
                    providerMetaData = providerMetaData
                )
                record.state = ApplicationState.PROVIDERS_INSTALLED
            }

            creator.callApplicationOnCreate(application)
            PluginProbes.probePluginLoaderState(application, record)
            record.state = ApplicationState.RUNNING
            Timber.tag(TAG).i(
                "Framework LoadedApk bind complete for $packageName " +
                    "(app=${application.javaClass.name}, base=${application.baseContext?.javaClass?.simpleName})"
            )
            restoreInstrumentation(prevInstr)
            application
        } catch (e: Exception) {
            restoreInstrumentation(prevInstr)
            GuestBreadcrumb.logThrowable("framework bind FAILED", e)
            Timber.tag(TAG).w(e, "Framework LoadedApk bind failed for $packageName, falling back to legacy bind")
            registry.remove(instanceId)
            null
        }
    }

    // v130-watchdog: main-looper stall sampler state.
    private var watchdogStarted = false
    @Volatile private var watchdogLastBeat = 0L
    @Volatile private var watchdogStallReported = false
    private var watchdogStallCount = 0
    private var watchdogStallStart = 0L

    /**
     * v130-watchdog: sample the main thread's stack whenever the
     * main looper stops responding. A heartbeat runnable on the
     * main looper refreshes watchdogLastBeat every 1s; a daemon
     * thread checks it every 1s and, when main has not beaten for
     * >3s, dumps main's stack into the breadcrumb file (once per
     * stall, plus a RECOVERED line when main resumes). Read-only
     * w.r.t. the guest: no behaviour change, bounded output (max
     * 20 stalls per process). Started once per guest process.
     * Motivation: launch157 ANRs persist on v129 but the ANR-time
     * stack is unobtainable through system channels on this device
     * (DropBox returns no new entries, /data/anr unreadable), so
     * the engine must capture the stall itself, in its own file.
     */
    private fun startWatchdog() {
        if (watchdogStarted) return
        watchdogStarted = true
        try {
            val mainLooper = android.os.Looper.getMainLooper() ?: return
            val mainHandler = android.os.Handler(mainLooper)
            watchdogLastBeat = android.os.SystemClock.uptimeMillis()
            val beat = object : Runnable {
                override fun run() {
                    watchdogLastBeat =
                        android.os.SystemClock.uptimeMillis()
                    try {
                        mainHandler.postDelayed(this, 1000L)
                    } catch (_: Throwable) {
                    }
                }
            }
            mainHandler.post(beat)
            val t = Thread({
                while (true) {
                    try {
                        Thread.sleep(1000L)
                    } catch (_: Throwable) {
                    }
                    try {
                        val now =
                            android.os.SystemClock.uptimeMillis()
                        val stuckFor = now - watchdogLastBeat
                        if (stuckFor > 3000L) {
                            if (!watchdogStallReported) {
                                watchdogStallReported = true
                                watchdogStallStart = now - stuckFor
                                if (watchdogStallCount < 20) {
                                    watchdogStallCount++
                                    val frames = try {
                                        mainLooper.thread?.stackTrace
                                    } catch (_: Throwable) {
                                        null
                                    }
                                    val top = frames?.take(25)
                                        ?.joinToString(" | ") {
                                            it.className + "." +
                                                it.methodName
                                        } ?: "<no stack>"
                                    GuestBreadcrumb.log(
                                        "v130-watchdog STUCK " +
                                            stuckFor + "ms main=" + top
                                    )
                                }
                            }
                        } else {
                            if (watchdogStallReported) {
                                watchdogStallReported = false
                                GuestBreadcrumb.log(
                                    "v130-watchdog RECOVERED after " +
                                        (now - watchdogStallStart) + "ms"
                                )
                            }
                        }
                    } catch (_: Throwable) {
                        // watchdog never dies on its own errors
                    }
                }
            }, "v130-watchdog")
            t.isDaemon = true
            t.start()
            GuestBreadcrumb.log("v130-watchdog started")
        } catch (_: Throwable) {
            // probe only; never break bind
        }
    }
}

/**
 * v52 diagnostic: compact identity summary of a framework LoadedApk
 * (identity hash + package fields + whether an Application is
 * already attached). Never throws. The LoadedApk fields read here
 * are all declared on android.app.LoadedApk itself.
 */
private fun loadedApkWitness(loadedApk: Any): String {
    fun field(name: String): Any? = try {
        val f = loadedApk.javaClass.getDeclaredField(name)
        f.isAccessible = true
        f.get(loadedApk)
    } catch (e: Exception) {
        null
    }
    val ai = field("mApplicationInfo") as? android.content.pm.ApplicationInfo
    val app = field("mApplication")
    val appDesc = if (app == null) {
        "null"
    } else {
        app.javaClass.name + "#" + System.identityHashCode(app)
    }
    return "loadedApk=#" + System.identityHashCode(loadedApk) +
        " mPackageName=" + field("mPackageName") +
        " ai.packageName=" + ai?.packageName +
        " ai.sourceDir=" + ai?.sourceDir +
        " mApplication=" + appDesc
}
