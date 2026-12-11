package com.nextvm.core.virtualization.engine

import android.content.Context
import android.content.Intent
import com.nextvm.core.apk.VirtualClassLoader
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Bundle
import com.nextvm.core.binder.BinderProxyManager
import com.nextvm.core.binder.VirtualCallerResolver
import com.nextvm.core.binder.proxy.ActivityBinderWrap
import com.nextvm.core.binder.proxy.ActivityManagerProxy
import com.nextvm.core.binder.proxy.ContentResolverProxy
import com.nextvm.core.binder.proxy.SystemServiceProxyManager
import com.nextvm.core.common.AndroidCompat
import com.nextvm.core.common.DebugFlags
import com.nextvm.core.common.DebugTrace
import com.nextvm.core.common.diagnostics.DiagChannel
import com.nextvm.core.common.diagnostics.DiagFiles
import com.nextvm.core.virtualization.diag.ContainerSelfCheck
import com.nextvm.core.virtualization.diag.SelfCheckRequest
import com.nextvm.core.virtualization.diag.PathProbe
import com.nextvm.core.framework.parsing.FrameworkApkParser
import com.nextvm.core.hook.AntiDetectionEngine
import com.nextvm.core.hook.JavaIoHooks
import com.nextvm.core.hook.IdentitySpoofingEngine
import com.nextvm.core.hook.NativeHookBridge
import com.nextvm.core.model.*
import com.nextvm.core.sandbox.NativeLibManager
import com.nextvm.core.sandbox.SandboxManager
import com.nextvm.core.sandbox.VirtualEnvironmentHook
import com.nextvm.core.services.VirtualServiceManager
import com.nextvm.core.virtualization.lifecycle.GuestBreadcrumb
import com.nextvm.core.virtualization.lifecycle.GuestProcessStopper
import com.nextvm.core.virtualization.lifecycle.VirtualApplicationManager
import com.nextvm.core.virtualization.lifecycle.VirtualConfigurationManager
import com.nextvm.core.virtualization.lifecycle.VirtualResourceManager
import com.nextvm.core.virtualization.process.InstanceRuntimeRegistry
import com.nextvm.core.virtualization.process.VirtualMultiProcessManager
import com.nextvm.core.virtualization.process.LaunchInput
import com.nextvm.core.virtualization.process.LaunchOutcome
import com.nextvm.core.virtualization.process.LaunchPlanner
import com.nextvm.core.virtualization.process.RecordSnapshot
import com.nextvm.core.virtualization.process.SessionDecision
import com.nextvm.core.virtualization.process.SlotLease
import com.nextvm.core.virtualization.process.SlotLeaseRegistry
import com.nextvm.core.virtualization.process.SlotReconciler
import com.nextvm.core.virtualization.process.SlotState
import com.nextvm.core.virtualization.process.SlotStatus
import com.nextvm.core.virtualization.process.SlotStatusProbe
import com.nextvm.core.virtualization.window.VirtualWindowManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import timber.log.Timber
import java.io.File
import javax.inject.Inject
import javax.inject.Singleton
import com.nextvm.core.common.diagnostics.DiagOutput
import com.nextvm.core.common.diagnostics.DiagnosticsHolder
import com.nextvm.core.common.diagnostics.DiagnosticsRouter
import com.nextvm.core.common.diagnostics.FileSink

/**
 * VirtualEngine — The heart of NEXTVM.
 *
 * Phase 2+ architecture: Uses REAL Android 16 framework code with comprehensive
 * subsystem orchestration for full guest app lifecycle.
 *
 * Sub-systems:
 * - FrameworkApkParser: APK parsing ported from Android 16's ApkLiteParseUtils
 * - VirtualServiceManager: Hosts VAMS, VPMS, service/broadcast/provider/intent/perm/network/GMS
 * - VirtualApplicationManager: Guest Application class lifecycle (instantiate, attach, onCreate)
 * - VirtualResourceManager: Guest app resource/asset loading
 * - VirtualConfigurationManager: Configuration change detection and dispatch
 * - SystemServiceProxyManager: 35 Android system service proxies
 * - ContentResolverProxy: ContentResolver interception
 * - IdentitySpoofingEngine: Build.*, ANDROID_ID, IMEI spoofing
 * - NativeHookBridge: PLT hooks for libc I/O redirect, /proc spoofing
 * - AntiDetectionEngine: Root/emulator/virtual environment detection bypass
 * - VirtualMultiProcessManager: Multi-process guest app support
 * - VirtualWindowManager: Window type management and UI interaction
 * - ActivityThread.mH hook: Runtime stub-to-real class swapping
 *
 * Initialization sequence (MUST follow this order):
 * 1. bypassHiddenApis()            → Unlock reflection access
 * 2. createVirtualDirectories()     → Set up sandbox file tree
 * 3. initializeStubRegistry()       → Map stubs to process slots
 * 4. initializeFrameworkServices()  → Start all virtual services
 * 5. installSystemServiceProxies()  → Hook 35 system services
 * 6. installNativeHooks()           → PLT hooks for file I/O & /proc
 * 7. installIdentitySpoofing()      → Device identity spoofing
 * 8. installAntiDetection()         → Root/emulator detection bypass
 * 9. installActivityThreadHook()    → Hook mH for class swapping
 * 10. loadInstalledApps()           → Restore from disk
 */

/** 两次"跨 guest 启动后收养 ORPHAN"之间的最小间隔（Binder 热路径防抖）。 */
private const val ORPHAN_ADOPT_MIN_INTERVAL_MS = 2_000L

@Singleton
class VirtualEngine @Inject constructor(
    private val context: Context,
    private val frameworkApkParser: FrameworkApkParser,
    private val serviceManager: VirtualServiceManager,
    // Application lifecycle
    private val applicationManager: VirtualApplicationManager,
    private val resourceManager: VirtualResourceManager,
    private val configurationManager: VirtualConfigurationManager,
    // System service proxies
    private val systemServiceProxyManager: SystemServiceProxyManager,
    private val contentResolverProxy: ContentResolverProxy,
    // Hook / Identity / Security
    private val identitySpoofingEngine: IdentitySpoofingEngine,
    private val nativeHookBridge: NativeHookBridge,
    private val antiDetectionEngine: AntiDetectionEngine,
    // Multi-process & Window
    private val multiProcessManager: VirtualMultiProcessManager,
    private val windowManager: VirtualWindowManager,
    // External storage / Environment hooks
    private val virtualEnvironmentHook: VirtualEnvironmentHook
) {
    companion object {
        private const val TAG = "VirtualEngine"

        /** slotStatus() 缓存窗口：连续点击/多页同时刷新时避免重复 binder 探测。 */
        private const val SLOT_STATUS_TTL_MS = 250L
    }

    // Engine state
    private val _status = MutableStateFlow(EngineStatus.NOT_INITIALIZED)
    val status: StateFlow<EngineStatus> = _status.asStateFlow()

    // Installed virtual apps
    private val _installedApps = MutableStateFlow<List<VirtualApp>>(emptyList())
    val installedApps: StateFlow<List<VirtualApp>> = _installedApps.asStateFlow()

    /**
     * 跨 guest 启动后收养 ORPHAN 的防抖时间戳（elapsedRealtime）。
     * 连续跳转（A→B→C）只触发一次收养，避免 Binder 热路径被反复拖慢。
     */
    @Volatile
    private var lastOrphanAdoptMs = 0L

    // Sub-systems
    private lateinit var stubRegistry: StubRegistry
    private lateinit var sandboxManager: SandboxManager
    private lateinit var processManager: VirtualProcessManager
    private lateinit var activityThreadHook: ActivityThreadHook
    private lateinit var binderProxyManager: BinderProxyManager

    /**
     * M3-2 影子状态：**只写不读**（读写判断仍走旧状态），用于对照与后续 M3-3/M3-4 切换。
     * lazy 避免与 initialize() 的 Step 顺序耦合（第一个写点才创建）。
     */
    private val instanceRegistry: InstanceRuntimeRegistry by lazy {
        InstanceRuntimeRegistry(VirtualConstants.MAX_PROCESS_SLOTS)
    }

    // Virtual directories
    private lateinit var virtualRoot: File
    private lateinit var apksDir: File
    private lateinit var dataDir: File

    // ClassLoader cache: instanceId -> DexClassLoader
    private val classLoaders = mutableMapOf<String, ClassLoader>()

    // Running apps: instanceId -> process slot
    private val runningApps = mutableMapOf<String, Int>()

    // 会话租约：instanceId -> slot/stub（Step 0a 只登记不使用；Step 2 起接管复用）
    private val slotLeases = SlotLeaseRegistry()

    // slotStatus() 的短 TTL 缓存（见 SLOT_STATUS_TTL_MS）
    private var lastSlotStatus: List<SlotStatus> = emptyList()
    private var lastSlotStatusAtMs = 0L

    // Thread-safety lock for initialization
    private val initLock = Any()

    /**
     * 方案 B：`initialize(stopAfterEarly = true)` 已跑到 Step 15。
     * `_status` 此时仍是 `INITIALIZING`，`initializeRest()` 负责跑 Step 16 并推到 `READY`。
     */
    @Volatile
    private var earlyPhaseDone = false

    // Flag to track if early ATHook was installed
    private var earlyHookInstalled = false

    /**
     * Install the ActivityThread.mH hook EARLY, synchronously on the main thread.
     *
     * This MUST be called in Application.onCreate() BEFORE the background init starts.
     * In child processes (:p0, :p1), Android sends EXECUTE_TRANSACTION immediately
     * after Application.onCreate() returns, so ATHook must be ready by then.
     *
     * This method does the minimum work needed for ATHook:
     * 1. Hidden API bypass (needed for reflection)
     * 2. StubRegistry initialization (needed for stub→real class mapping)
     * 3. ATHook installation (hooks ActivityThread.mH.mCallback)
     */
    /**
     * v44: wrap the raw "activity" binder in ServiceManager's cache.
     * Must run synchronously from Application.onCreate — before any
     * guest code can capture the binder — because launch61 proved
     * guest AMS traffic uses that raw channel, not the replaced
     * ActivityManager singleton. Hidden-API bypass runs first inside
     * installActivityThreadHookEarly; this is called right after it.
     */
    /**
     * 容器自检：主动验证路径重定向、写入隔离、诊断通道与配置。
     * 由 CmdReceiver 的 SELF_CHECK 触发，返回一行 hookcheck 汇总。
     */
    /**
     * 主进程自检；`guestInstanceId` 非空时再给该 guest 写一份自检请求（等它下次 resume 消费）。
     *
     * **仅 debug 包**：release 直接返回 skipped，不写 checks.log、不写请求文件。
     */
    fun selfCheck(guestInstanceId: String? = null): String {
        if (!DebugFlags.isDebugBuild()) return "hookcheck skipped(release build)"
        // 写入目标用 app 私有 cacheDir：自检不该在 virtualRoot（用户/Files 页面可见）留任何痕迹。
        val writeRoot = java.io.File(context.cacheDir, "selfcheck")
        val conf = java.io.File(context.filesDir, "path_spoof.conf")
        val diag = java.io.File(context.filesDir, DiagFiles.DEBUG_TRACE)
        val probe = object : PathProbe {
            override fun add(fromPrefix: String, toPrefix: String) =
                nativeHookBridge.addPathRedirection(fromPrefix, toPrefix)
            override fun remove(fromPrefix: String) =
                nativeHookBridge.removePathRedirection(fromPrefix)
            override fun translate(path: String) = nativeHookBridge.translatePath(path)
            override fun redirectionCount() = nativeHookBridge.getRedirectionCount()
            override fun nativeAvailable() = nativeHookBridge.isNativeAvailable()
            override fun ruleSnapshot() = nativeHookBridge.getPathRedirectSnapshot()
            override fun javaIoStats() = JavaIoHooks.stats()
            override fun javaIoInstalled() = JavaIoHooks.installed
        }
        val checker = ContainerSelfCheck(
            paths = probe,
            writeRoot = writeRoot,
            confText = if (conf.exists()) runCatching { conf.readText() }.getOrNull() else null,
            diagFile = diag,
        )
        val checks = checker.run()
        val line = checker.report(checks)
        runCatching {
            val ch = DiagChannel(java.io.File(context.filesDir, DiagFiles.CHECKS))
            ch.append("S selfcheck $line\n")
            // 每项 detail 也落盘：否则 fail 了无法诊断（只有一行汇总看不出原因）
            checks.forEach { c ->
                ch.append("S selfcheck.${c.id} ${if (c.ok) "ok" else "FAIL"} ${c.detail}\n")
            }
        }
        // guest 侧：只写请求文件，不阻塞（guest 下次 resume 时自己跑并写 checks.log）
        val guestNote = if (guestInstanceId == null) {
            ""
        } else runCatching {
            val dir = java.io.File(sandboxManager.getAppDir(guestInstanceId), "files")
            if (SelfCheckRequest.request(dir)) {
                " guestRequest=$guestInstanceId"
            } else {
                " guestRequest=FAILED($guestInstanceId)"
            }
        }.getOrElse { " guestRequest=FAILED(${it.javaClass.simpleName})" }
        return line + guestNote
    }

    fun installActivityBinderWrapEarly(context: Context) {
        ActivityBinderWrap.install(context)
    }

    /**
     * 首趟 native patch，**必须同步调用**（早于 guest 的 ContentProvider/Application.onCreate）。
     *
     * 只做两次 `dl_iterate_phdr`（几百 µs）；[initialize] 里仍会再调一次（幂等，直接返回）。
     * 不同步会导致"hook 安装时刻不确定"，实测出现过 4.3s 窗口。
     * 说明见 docs/设计/设计-嵌合方案v2-联网核实后完善.md §8.2
     */
    fun initNativeHooksEarly(context: Context) {
        try {
            nativeHookBridge.initNativeHooks(context)
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "initNativeHooksEarly failed — hooks install later")
        }
    }

    fun installActivityThreadHookEarly(context: Context) {
        try {
            // 1. Hidden API bypass (fast, ~10ms)
            AndroidCompat.bypassHiddenApis()

            // 2. Initialize virtual directories early so getDataDir()/getNativeLibDir()
            // work immediately when handleLaunchActivityItem runs on the main thread
            // BEFORE the background initialize() has completed.
            if (!::virtualRoot.isInitialized) {
                virtualRoot = File(context.filesDir, VirtualConstants.VIRTUAL_DIR)
                apksDir = File(virtualRoot, VirtualConstants.VIRTUAL_APKS_DIR)
                dataDir = File(virtualRoot, VirtualConstants.VIRTUAL_DATA_DIR)
                virtualRoot.mkdirs()
                apksDir.mkdirs()
                dataDir.mkdirs()
            }

            // 3. Initialize StubRegistry (fast, ~5ms)
            if (!::stubRegistry.isInitialized) {
                stubRegistry = StubRegistry()
            }

            // 4. Install ATHook synchronously (hooks mH.mCallback + Instrumentation)
            if (!::activityThreadHook.isInitialized) {
                activityThreadHook = ActivityThreadHook(context, stubRegistry, this)
                activityThreadHook.install()
                // CRITICAL: Install Instrumentation hook immediately so newActivity()
                // is intercepted from the very first EXECUTE_TRANSACTION message.
                // Without this, the system Instrumentation will try to load guest
                // classes with the wrong ClassLoader, causing ClassNotFoundException.
                activityThreadHook.installInstrumentationHookEarly()
            }

            earlyHookInstalled = true
            Timber.tag(TAG).i("ATHook installed early (main thread) ✓")
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to install early ATHook — guest apps may show blank screen")
        }
    }

    /**
     * Initialize the virtual engine.
     * MUST be called before any other operation.
     * Order matters — follow the sequence exactly.
     * Thread-safe: concurrent calls are handled gracefully.
     */
    /**
     * 包裹 `initialize()` 的每一步，把耗时写进 `debug-trace.log`（`DebugTrace.event`）。
     *
     * 为什么必须落文件：guest 进程里 `Timber` 被 ROM 吞，`initialize()` 到底哪步慢一直无法定量。
     * 详见 `docs/架构/架构-就绪依赖与早期窗口.md` §2.2。
     */
    private inline fun <T> timedStep(step: String, block: () -> T): T {
        val t0 = android.os.SystemClock.elapsedRealtime()
        try {
            return block()
        } finally {
            val ms = android.os.SystemClock.elapsedRealtime() - t0
            com.nextvm.core.common.DebugTrace.event("engine", "$step ${ms}ms")
        }
    }

    /**
     * 初始化引擎。
     *
     * @param stopAfterEarly `true` 时只跑到 Step 15（诊断 + 所有代理安装，实测约 72 ms），
     *        状态停在 `INITIALIZING`；随后必须由 [initializeRest] 跑 Step 16 并推到 `READY`。
     *        方案 B 用它把"早期能力就绪"从"扫 APK 生成图标"里拆出来。
     *        详见 `docs/架构/架构-就绪依赖与早期窗口.md` §2.3。
     */
    fun initialize(stopAfterEarly: Boolean = false): VmResult<Unit> {
        synchronized(initLock) {
            if (_status.value == EngineStatus.READY) {
                Timber.tag(TAG).d("Engine already initialized")
                return VmResult.Success(Unit)
            }

            if (_status.value == EngineStatus.INITIALIZING) {
                // 方案 B：早期阶段已完成、等 Step 16 —— 不在这里死等，交给 initializeRest
                if (earlyPhaseDone) {
                    Timber.tag(TAG).d("Engine early phase done, Step 16 pending")
                    return if (stopAfterEarly) {
                        VmResult.Success(Unit)
                    } else {
                        initializeRest()
                    }
                }
                Timber.tag(TAG).d("Engine initialization already in progress, waiting...")
                // Wait for existing init to complete (max 30 seconds)
                val startTime = System.currentTimeMillis()
                while (_status.value == EngineStatus.INITIALIZING && !earlyPhaseDone) {
                    if (System.currentTimeMillis() - startTime > 30_000) {
                        return VmResult.Error("Engine initialization timed out")
                    }
                    Thread.sleep(100)
                }
                if (earlyPhaseDone) {
                    return if (stopAfterEarly) VmResult.Success(Unit) else initializeRest()
                }
                return if (_status.value == EngineStatus.READY) {
                    VmResult.Success(Unit)
                } else {
                    VmResult.Error("Engine initialization failed")
                }
            }

            _status.value = EngineStatus.INITIALIZING
        Timber.tag(TAG).i("Initializing NEXTVM Virtual Engine (Phase 2+)...")

        try {
            // ===== 诊断输出（sandboxsensor）：checks.log 是验证序列，格式稳定可 diff =====
            runCatching {
                DiagnosticsHolder.install(
                    DiagnosticsRouter(
                        listOf(FileSink(java.io.File(context.filesDir, "checks.log")))
                    )
                )
            }.onFailure {
                Timber.tag(TAG).w(it, "diagnostics install failed (non-fatal)")
            }

            // Step 1: Bypass hidden API restrictions (MUST be first)
            if (!AndroidCompat.bypassHiddenApis()) {
                Timber.tag(TAG).w("Hidden API bypass failed — some features may not work")
            }

            // Step 2: Create virtual directory structure
            createVirtualDirectories()

            // Step 3: Initialize core sub-systems
            // (Skip StubRegistry if already initialized by installActivityThreadHookEarly)
            if (!::stubRegistry.isInitialized) {
                stubRegistry = StubRegistry()
            }
            sandboxManager = SandboxManager(context, virtualRoot)
            processManager = VirtualProcessManager(VirtualConstants.MAX_PROCESS_SLOTS)

            // Step 4: Initialize ALL framework services (VPMS + VAMS + 7 more services)
            timedStep("step4.services") { serviceManager.initialize(context) }
            Timber.tag(TAG).d("Framework services initialized (9 services)")

            // Step 5: Install system service proxies (35 Android system services)
            timedStep("step5.proxies") { systemServiceProxyManager.installAllProxies(context) }
            Timber.tag(TAG).d("System service proxies installed (35 services)")

            // Step 5.5: Install IActivityManager + IPackageManager Binder proxies
            // These intercept critical IPC calls (startActivity, getContentProvider, etc.)
            // and fix callingPackage to match the host UID, preventing SecurityException.
            binderProxyManager = BinderProxyManager(context, serviceManager.packageManager)
            binderProxyManager.installAllProxies()
            Timber.tag(TAG).d("Binder proxies installed (IActivityManager + IPackageManager)")

            // Step 5.5 之后：把所有"挂到别的对象上"的钩子一次绑完。
            // **必须在 installAllProxies() 之后** —— ActivityManagerProxy.activeInstance 是在
            // 它的 init 块里设置的，更早绑定时 null 会让 ?.let 静默跳过（2026-12-10 实测：
            // 放 Step 3 导致 adoptOrphans 从未被触发，查了三轮）。
            bindEngineHooks()

            // Step 6: Install ContentResolver proxy
            timedStep("step6.contentResolver") { contentResolverProxy.install(context) }
            Timber.tag(TAG).d("ContentResolver proxy installed")

            // Step 7: Install native PLT hooks (file I/O redirect, /proc spoofing)
            // NOTE: Native GOT patching can SIGSEGV on some devices if libraries have
            // Full RELRO or unusual ELF layouts. We catch any exception from the Kotlin
            // side, but a native crash will still terminate the process. The native code
            // includes address validation to prevent this.
            try {
                nativeHookBridge.initNativeHooks(context)
                Timber.tag(TAG).d("Native hook bridge initialized")
            } catch (e: Exception) {
                Timber.tag(TAG).w(e, "Native hook bridge failed — Java-level hooks only")
            }

            // Step 8: Initialize identity spoofing engine
            identitySpoofingEngine.initialize()
            Timber.tag(TAG).d("Identity spoofing engine initialized")

            // Step 9: Initialize anti-detection engine
            antiDetectionEngine.initialize()
            Timber.tag(TAG).d("Anti-detection engine initialized")

            // Step 10: Initialize application lifecycle manager
            applicationManager.initialize(context)
            Timber.tag(TAG).d("Application lifecycle manager initialized")

            // Step 11: Initialize resource manager
            resourceManager.initialize(context)
            Timber.tag(TAG).d("Resource manager initialized")

            // Step 12: Initialize configuration change manager
            configurationManager.initialize(context)
            Timber.tag(TAG).d("Configuration change manager initialized")

            // Step 13: Initialize multi-process manager
            multiProcessManager.initialize(context)
            Timber.tag(TAG).d("Multi-process manager initialized")

            // Step 14: Initialize window manager
            windowManager.initialize(context)
            Timber.tag(TAG).d("Window manager initialized")

            // Step 14b: Initialize network manager
            serviceManager.networkManager.initialize(context)
            Timber.tag(TAG).d("Network manager initialized")

            // Note: Hybrid GMS Manager is initialized by serviceManager.initialize() above

            // Step 15: Hook ActivityThread.mH for class swapping
            // (Skip if already installed by installActivityThreadHookEarly)
            if (!earlyHookInstalled) {
                activityThreadHook = ActivityThreadHook(context, stubRegistry, this)
                activityThreadHook.install()
            }

            // Step 15.5: 补装 deferred proxy（`NotificationManager.sService` 在 init 时常常还是 null，
            // 会被登记成 deferred）。**这一步必须在 early 阶段做**：
            // `installDeferredProxies()` 原先只在 `launch()` 里调，而 launch 跑在容器主进程，
            // 每个 guest 进程自己从来不会补装 —— 结果 guest 的通知代理永远没装。
            timedStep("step15_5.deferred") { systemServiceProxyManager.installDeferredProxies() }

            // 方案 B 的第一阶段到此为止：诊断 + Step 1-15（实测约 72 ms）已在本次调用内完成，
            // 状态停在 INITIALIZING（`initializeRest()` 会把它推到 READY）。
            if (stopAfterEarly) {
                earlyPhaseDone = true
                Timber.tag(TAG).i(
                    "Virtual Engine EARLY phase done (diagnostics + Step 1-15); " +
                        "Step 16 deferred — see initializeRest()"
                )
                return VmResult.Success(Unit)
            }

            // Step 16: Load previously installed apps from disk
            timedStep("step16.loadApps") { loadInstalledApps() }

            _status.value = EngineStatus.READY
            Timber.tag(TAG).i("NEXTVM Virtual Engine initialized successfully (all subsystems online)")
            return VmResult.Success(Unit)

        } catch (e: Exception) {
            _status.value = EngineStatus.ERROR
            Timber.tag(TAG).e(e, "Failed to initialize virtual engine")
            return VmResult.Error("Engine initialization failed: ${e.message}", e)
        }
        } // synchronized(initLock)
    }

    /**
     * 方案 B 的第二阶段：只跑 `loadInstalledApps`（实测 25 ms，首次启动 100–400 ms 因要生成 icon PNG）。
     *
     * 前提：`initialize(stopAfterEarly = true)` 已成功（`earlyPhaseDone == true`）。
     * 完成后把状态推到 `READY` —— 之前处于 `INITIALIZING`，`ensureInitialized()` 会等它。
     */
    fun initializeRest(): VmResult<Unit> {
        synchronized(initLock) {
            if (_status.value == EngineStatus.READY) {
                return VmResult.Success(Unit)
            }
            if (!earlyPhaseDone) {
                // 没跑过 early（例如其它入口直接调 initializeRest）—— 走完整流程
                return initialize()
            }
            return try {
                timedStep("step16.loadApps") { loadInstalledApps() }
                _status.value = EngineStatus.READY
                Timber.tag(TAG).i(
                    "Virtual Engine fully initialized (Step 16 done: " +
                        "${_installedApps.value.size} apps)"
                )
                VmResult.Success(Unit)
            } catch (e: Exception) {
                _status.value = EngineStatus.ERROR
                Timber.tag(TAG).e(e, "initializeRest (Step 16) failed")
                VmResult.Error("Engine rest-phase failed: ${e.message}", e)
            }
        }
    }

    /**
     * 安装 APK 进虚拟环境。
     */
    fun installApp(apkPath: String): VmResult<VirtualApp> {
        ensureInitialized()

        Timber.tag(TAG).i("Installing APK: $apkPath")

        try {
            // 1. Parse APK using Android 16 framework parser
            val apkFile = File(apkPath)
            val result = frameworkApkParser.parseFullPackage(apkFile)
            val parseResult = when (result) {
                is com.nextvm.core.framework.parsing.ParseResult.Success -> result.result
                is com.nextvm.core.framework.parsing.ParseResult.Error -> {
                    return VmResult.Error("Failed to parse APK: ${result.errorMessage ?: "unknown error"}")
                }
            }

            val packageName = parseResult.packageName
            val appName = parseResult.appName

            Timber.tag(TAG).d("Parsed APK: $packageName ($appName)")

            // 2. Generate unique instance ID
            val instanceId = "${packageName}_${System.currentTimeMillis()}"

            // 3. Copy APK to virtual storage
            val virtualApkPath = copyApkToVirtualStorage(apkPath, instanceId, packageName)

            // 3.5. Discover and COPY split APKs (critical for Unity/native apps)
            // Split APKs contain native libs (libmain.so, libil2cpp.so, etc.)
            // that Play Store app bundles separate into split_config.{abi}.apk
            val discoveredSplits = discoverSplitApks(apkPath, packageName)
            val virtualSplitPaths = mutableListOf<String>()
            if (discoveredSplits.isNotEmpty()) {
                Timber.tag(TAG).d("Discovered ${discoveredSplits.size} split APKs for $packageName")
                for (splitPath in discoveredSplits) {
                    try {
                        val splitName = File(splitPath).name
                        val destFile = File(apksDir, "${instanceId}_${splitName}")
                        File(splitPath).copyTo(destFile, overwrite = true)
                        destFile.setWritable(false, false)
                        destFile.setReadable(true, false)
                        destFile.setExecutable(false, false)
                        createApkGuardLink(destFile)
                        virtualSplitPaths.add(destFile.absolutePath)
                        Timber.tag(TAG).d("Copied split APK: $splitName")
                    } catch (e: Exception) {
                        Timber.tag(TAG).w("Failed to copy split $splitPath: ${e.message}")
                        // Try using original path as fallback
                        virtualSplitPaths.add(splitPath)
                    }
                }
            }

            // 4. Extract native libraries using NativeLibManager (handles all APKs)
            val allApkPaths = buildList {
                add(virtualApkPath)
                addAll(virtualSplitPaths)
            }
            val dataRoot = File(virtualRoot, "data")
            val nativeLibResult = NativeLibManager.extractNativeLibs(allApkPaths, instanceId, dataRoot)

            // 5. Create isolated data directory tree
            sandboxManager.createAppDataDir(instanceId, packageName)

            // 6. Assign process slot
            val slot = processManager.allocateSlot(instanceId)
            if (slot < 0) {
                return VmResult.Error("No free process slots available (max: ${VirtualConstants.MAX_PROCESS_SLOTS})")
            }

            // 7. Main launcher activity (already found during parsing)
            val mainActivity = parseResult.mainActivity

            // 8. Determine native ABI support
            val nativeAbis = parseResult.nativeAbis.ifEmpty {
                parseResult.apkLite?.let { apkLite ->
                    val abis = mutableListOf<String>()
                    if (apkLite.isMultiArch) abis.add("multi-arch")
                    abis
                } ?: emptyList()
            }

            // 9. Create VirtualApp record with Android 16 framework fields
            // Build activity-alias mapping: alias name → real target activity
            val activityAliases = parseResult.activities
                .filter { it.targetActivity != null }
                .associate { it.className to it.targetActivity!! }

            val virtualApp = VirtualApp(
                packageName = packageName,
                appName = appName,
                versionName = parseResult.versionName,
                versionCode = parseResult.versionCode,
                icon = parseResult.icon,
                apkPath = virtualApkPath,
                instanceId = instanceId,
                processSlot = slot,
                is64Bit = parseResult.apkLite?.isMultiArch != false,
                mainActivity = mainActivity,
                activities = parseResult.activities.map { it.className },
                services = parseResult.services.map { it.className },
                providers = parseResult.providers.map { it.className },
                receivers = parseResult.receivers.map { it.className },
                // Android 16 framework fields
                minSdkVersion = parseResult.apkLite?.minSdkVersion ?: 1,
                targetSdkVersion = parseResult.apkLite?.targetSdkVersion ?: 35,
                isMultiArch = parseResult.apkLite?.isMultiArch ?: false,
                use32bitAbi = parseResult.apkLite?.use32bitAbi ?: false,
                extractNativeLibs = parseResult.apkLite?.extractNativeLibs ?: true,
                useEmbeddedDex = parseResult.apkLite?.useEmbeddedDex ?: false,
                isDebuggable = parseResult.apkLite?.isDebuggable ?: false,
                installLocation = parseResult.apkLite?.installLocation ?: 0,
                pageSizeCompat = parseResult.apkLite?.pageSizeCompat ?: 0,
                splitApkPaths = virtualSplitPaths.ifEmpty {
                    parseResult.packageLite?.splitApkPaths ?: emptyList()
                },
                splitNames = parseResult.packageLite?.splitNames ?: emptyList(),
                hasSplitApks = (parseResult.packageLite?.splitApkPaths?.isNotEmpty()) == true,
                isolatedSplits = parseResult.apkLite?.isolatedSplits ?: false,
                applicationClassName = parseResult.applicationClassName,
                requestedPermissions = parseResult.permissions,
                nativeAbis = nativeAbis,
                activityAliases = activityAliases,
                dataDir = sandboxManager.getAppDir(instanceId).absolutePath,
                libDir = nativeLibResult.libDir,
                librarySearchPath = nativeLibResult.librarySearchPath,
                primaryAbi = nativeLibResult.selectedAbi,
                cacheDir = sandboxManager.getCacheDir(instanceId).absolutePath
            )

            // 10. Register in virtual PMS (real service, not proxy)
            serviceManager.packageManager.registerPackage(virtualApp, parseResult)

            // 10.2. Initialize and AUTO-GRANT all permissions for the virtual app.
            // This ensures checkPermission/checkOp returns GRANTED for everything,
            // so guest apps never see permission denial dialogs or Settings redirects.
            serviceManager.permissionManager.initializePermissions(
                packageName = packageName,
                requestedPermissions = parseResult.permissions,
                overrides = virtualApp.permissionOverrides
            )
            serviceManager.permissionManager.grantAllPermissions(packageName)
            Timber.tag(TAG).d("All permissions auto-granted for $packageName")

            // 10.5. Register with Binder proxies (so AMProxy/PMProxy know about this app)
            if (::binderProxyManager.isInitialized) {
                binderProxyManager.registerVirtualApp(virtualApp)
            }

            // 10.6. Register external storage for file explorer support
            virtualEnvironmentHook.registerInstance(instanceId, packageName)
            systemServiceProxyManager.registerVirtualSdcard(
                instanceId,
                sandboxManager.getExternalStorageDir(instanceId).absolutePath
            )

            // 11. Save to persistent storage
            saveVirtualApp(virtualApp)

            // 12. Update installed apps list
            val current = _installedApps.value.toMutableList()
            current.add(virtualApp)
            _installedApps.value = current

            Timber.tag(TAG).i("App installed: ${virtualApp.appName} (${virtualApp.instanceId})")
            return VmResult.Success(virtualApp)

        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to install APK: $apkPath")
            return VmResult.Error("Installation failed: ${e.message}", e)
        }
    }

    /**
     * Launch a virtual app by its instance ID.
     *
     * [forceNewSession]=true 时跳过"复用已有会话"，强制分配新 stub → 新 Task（"启动新实例"用）。
     */
    fun launchApp(
        instanceId: String,
        activityName: String? = null,
        forceNewSession: Boolean = false,
    ): VmResult<Unit> {
        ensureInitialized()

        val app = findApp(instanceId)
            ?: return VmResult.Error("App not found: $instanceId")

        Timber.tag(TAG).i("Launching: ${app.appName} (${app.instanceId})")

        try {
            // 0. 先回收 STALE（进程已不在的会话），避免死租约占着 slot、挡住新会话
            runCatching { reconcileSlots() }

            // 1. Find main activity (from VPMS, the real service)
            // activityName 优先（命令行 LAUNCH_ACTIVITY 用）；否则回退到 LAUNCHER。
            // 容器在启动 guest 时只解析 LAUNCHER 组件，因此「启动任意 Activity」
            // 必须走这条显式通道（sandboxsensor 补丁）。
            val mainActivity = activityName?.takeIf { it.isNotBlank() }
                ?: app.mainActivity
                ?: serviceManager.packageManager.getMainActivity(app.packageName)
                ?: return VmResult.Error("No main activity found for ${app.packageName}")

            // 2. 取会话事实（租约 + 该实例在该 slot 上的真实状态）
            // forceNewSession：故意不传租约 → planner 必走 NEW_SESSION（新 stub → 新 Task），
            // 但也不会释放既有租约（dropLease 需 lease 非空）。
            val lease = if (forceNewSession) null else slotLeases.byInstance(instanceId)
            val leaseStatus = if (lease != null) {
                slotStatus().firstOrNull { it.slot == lease.slot && it.instanceId == instanceId }
            } else {
                null
            }
            if (leaseStatus != null && leaseStatus.taskId > 0) {
                slotLeases.noteTaskId(instanceId, leaseStatus.taskId)
            }

            // 3. Get launch mode from VPMS and convert to string for StubRegistry
            val launchModeInt = serviceManager.packageManager.getActivityLaunchMode(
                app.packageName, mainActivity
            )
            val launchMode = when (launchModeInt) {
                android.content.pm.ActivityInfo.LAUNCH_SINGLE_TOP -> "singleTop"
                android.content.pm.ActivityInfo.LAUNCH_SINGLE_TASK -> "singleTask"
                android.content.pm.ActivityInfo.LAUNCH_SINGLE_INSTANCE -> "singleInstance"
                else -> "standard"
            }

            // 4. 纯决策：复用 / 沿用原 stub / 新会话 / 池耗尽（见 LaunchPlanner）
            val input = LaunchInput(
                instanceId = instanceId,
                packageName = app.packageName,
                slot = app.processSlot,
                mainActivity = mainActivity,
                launchMode = launchMode,
                sessionReuseEnabled = DebugFlags.isOn(DebugFlags.SESSION_REUSE, true),
                lease = lease,
                status = leaseStatus,
                stubCandidates = stubRegistry.candidatesFor(app.processSlot, launchMode),
            )
            // 诊断（只采集）：`slot` 用的是 `app.processSlot`（JSON 旧值），
            // 与 processManager 的实际分配可能不同 ⇒ 候选 stub 指向别人的池。
            DiagnosticsHolder.stage(
                "slot",
                "launch-input instance=$instanceId pkg=${app.packageName} " +
                    "jsonSlot=${app.processSlot} " +
                    "pmSlot=${processManager.getSlotForInstance(instanceId)} " +
                    "leaseSlot=${lease?.slot ?: "-"} " +
                    "candidates=${input.stubCandidates.joinToString(",")} " +
                    "mode=$launchMode forceNew=$forceNewSession",
            )

            fun failNoStub(): VmResult.Error {
                val msg = LaunchPlanner.noStubMessage(input)
                DiagnosticsHolder.error("slot", msg)
                DebugTrace.fail("slot", msg)
                Timber.tag(TAG).e(msg)
                return VmResult.Error(msg)
            }

            var plan = when (val outcome = LaunchPlanner.plan(input)) {
                is LaunchOutcome.Failed -> {
                    DiagnosticsHolder.error("slot", outcome.message)
                    DebugTrace.fail("slot", outcome.message)
                    Timber.tag(TAG).e(outcome.message)
                    return VmResult.Error(outcome.message)
                }
                is LaunchOutcome.Planned -> outcome.plan
            }
            if (plan.dropLease) {
                slotLeases.release(instanceId)
                // M3-3 修正：丢弃旧会话租约后必须同步 detach registry，
                // 否则 registry 残留旧 slot ⇒ 读切换会把实例算到错的槽。
                shadowDetach(instanceId, "drop-lease")
            }

            // 5. 执行：先试切前台；失败降级为"沿用原 stub 重开"（不能再分配新 stub）
            if (plan.decision == SessionDecision.BRING_TO_FRONT) {
                val taskId = leaseStatus?.taskId ?: 0
                if (bringTaskToFront(taskId)) {
                    DiagnosticsHolder.stage(
                        "slot",
                        "reuse bringToFront instance=$instanceId slot=${plan.slot} task=$taskId",
                    )
                    runningApps[instanceId] = app.processSlot
                    updateAppState(instanceId) {
                        it.copy(isRunning = true, lastLaunchedAt = System.currentTimeMillis())
                    }
                    shadowAttach(instanceId, app.packageName, plan.slot, lease?.stubClassName, "reuse")
                    Timber.tag(TAG).i(
                        "Reused live session: ${app.appName} (slot=${plan.slot} task=$taskId)"
                    )
                    return VmResult.Success(Unit)
                }
                val fallbackStub = lease?.stubClassName
                    ?: stubRegistry.candidatesFor(app.processSlot, launchMode).firstOrNull()
                    ?: return failNoStub()
                plan = plan.copy(
                    decision = SessionDecision.REUSE_STUB,
                    stubClass = fallbackStub,
                )
            }

            val stubClass = plan.stubClass ?: return failNoStub()
            if (plan.registerLease) {
                // 先标记占用 + 登记租约再启动：进程起来了但租约缺失会变成 ORPHAN（只能人工清理）
                stubRegistry.markInUse(stubClass)
                slotLeases.acquire(app.processSlot, instanceId, stubClass)
                DiagnosticsHolder.stage(
                    "slot",
                    "stub-lease acquired instance=$instanceId slot=${app.processSlot} " +
                        "stub=$stubClass owned=" + slotLeases.stubsOfInstance(instanceId)
                        .joinToString(",") { it.stubClassName },
                )
            }

            // 4. Build the swapped intent
            val intent = Intent().apply {
                setClassName(context.packageName, stubClass)
                putExtra(VirtualIntentExtras.TARGET_PACKAGE, app.packageName)
                putExtra(VirtualIntentExtras.TARGET_ACTIVITY, mainActivity)
                putExtra(VirtualIntentExtras.INSTANCE_ID, app.instanceId)
                putExtra(VirtualIntentExtras.APK_PATH, app.apkPath)
                putExtra(VirtualIntentExtras.PROCESS_SLOT, app.processSlot)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }

            // 5. Create ClassLoader for guest app (if not cached)
            if (!classLoaders.containsKey(instanceId)) {
                val classLoader = VirtualClassLoader.createClassLoader(
                    apkPath = app.apkPath,
                    instanceId = instanceId,
                    parentDir = virtualRoot,
                    prebuiltLibrarySearchPath = app.librarySearchPath.ifEmpty { null },
                    splitApkPaths = app.splitApkPaths
                )
                classLoaders[instanceId] = classLoader
                GuestClassLoaderRegistry.register(app.packageName, instanceId, classLoader)
            }

            // 6. Register process start in VAMS (real service)
            serviceManager.activityManager.startProcess(
                packageName = app.packageName,
                instanceId = app.instanceId,
                processSlot = app.processSlot
            )

            // 7. Start activity in VAMS
            serviceManager.activityManager.startActivity(
                packageName = app.packageName,
                activityName = mainActivity,
                instanceId = app.instanceId,
                stubClassName = stubClass,
                launchMode = launchModeInt
            )

            // 8. Register in running apps
            runningApps[instanceId] = app.processSlot
            shadowAttach(instanceId, app.packageName, app.processSlot, stubClass, "launch")

            // 8.3: Activate external storage hooks for this instance.
            // This redirects Environment.getExternalStorageDirectory() and
            // file I/O paths (/sdcard/, /storage/emulated/0/) to the sandbox.
            val sdcardDir = sandboxManager.getExternalStorageDir(instanceId)
            virtualEnvironmentHook.activateForInstance(instanceId, app.packageName)
            nativeHookBridge.setupExternalStorageRedirections(instanceId, sdcardDir.absolutePath)

            // 8.5: Install any deferred service proxies (e.g., NotificationManager)
            systemServiceProxyManager.installDeferredProxies()

            // 9. Mark as launched in VPMS
            serviceManager.packageManager.markAsLaunched(app.packageName)

            // 10. Update app state
            updateAppState(instanceId) { it.copy(isRunning = true, lastLaunchedAt = System.currentTimeMillis()) }

            // 10.5: Drain any FCM messages that arrived while the app was offline.
            // These are queued by NextVmFcmService when the target instance wasn't running.
            try {
                val fcmProxy = serviceManager.gmsManager.fcmProxy
                val pending = fcmProxy.drainPendingMessages(instanceId)
                if (pending.isNotEmpty()) {
                    Timber.tag(TAG).d("Draining ${pending.size} queued FCM messages for $instanceId")
                    pending.forEach { message ->
                        val deliveryIntent = fcmProxy.buildDeliveryIntent(instanceId, message)
                        deliverFcmToInstance(instanceId, deliveryIntent)
                    }
                }
            } catch (e: Exception) {
                Timber.tag(TAG).w("FCM drain failed for $instanceId: ${e.message}")
            }

            // 11. Launch via real system (it sees a valid stub component)
            context.startActivity(intent)

            Timber.tag(TAG).i("Launched: ${app.appName} via stub $stubClass (launchMode=$launchMode)")
            return VmResult.Success(Unit)

        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to launch: ${app.appName}")
            return VmResult.Error("Launch failed: ${e.message}", e)
        }
    }

    /**
     * Stop a running virtual app.
     */
    fun stopApp(instanceId: String): VmResult<Unit> {
        val slot = runningApps.remove(instanceId)
        shadowDetach(instanceId, "stop")
        val pmSlot = processManager.getSlotForInstance(instanceId)
        // slot 可能为 null（容器重启后 runningApps 是空的），用 processManager 兜底 ——
        // 否则 releaseSlot 会被跳过，槽永久占用。
        val effectiveSlot = slot ?: pmSlot.takeIf { it >= 0 }
        DiagnosticsHolder.stage(
            "slot",
            "stop-begin instance=$instanceId runningAppsSlot=${slot ?: "null"} " +
                "pmSlot=$pmSlot effectiveSlot=${effectiveSlot ?: "null"} " +
                "stubRegistryInit=${::stubRegistry.isInitialized}",
        )
        // **先清 AMS 任务，再 SIGKILL**：反过来时 Activity 已处于"进程已死"的怪异状态，
        // finishAndRemoveTask 可能失败；而且 AMS 的 TaskRecord 残留会让下次 LAUNCH
        // 拿到 START_DELIVERED_TO_TOP(3) ⇒ 不创建进程 ⇒ 静默失败。
        // 判据用 **instanceId**（不是 slot / 类名）—— 见 closeWindowsOfInstance 的 KDoc。
        val closed = runCatching { closeWindowsOfInstance(instanceId) }.getOrDefault(0)
        DiagnosticsHolder.stage(
            "slot",
            "stop cleanup-instance instance=$instanceId closedTasks=$closed",
        )
        if (slot != null) {
            // Kill process in VAMS (takes instanceId, not slot)
            serviceManager.activityManager.killProcess(instanceId)
            processManager.releaseSlot(slot)
            classLoaders.remove(instanceId)
            val pkg = findApp(instanceId)?.packageName ?: instanceId.substringBefore('_')
            GuestClassLoaderRegistry.unregister(pkg, instanceId)

            // Deactivate storage hooks for this instance
            nativeHookBridge.removeExternalStorageRedirections()
            nativeHookBridge.removeAppRedirections(pkg)
            nativeHookBridge.removePathFidelityRedirections(pkg)
            virtualEnvironmentHook.deactivate()

            // Clean up GMS state (FCM tokens, auth state, Binder connections, billing)
            try {
                serviceManager.gmsManager.cleanupInstance(instanceId)
            } catch (e: Exception) {
                Timber.tag(TAG).w("GMS cleanup failed for $instanceId: ${e.message}")
            }

            updateAppState(instanceId) { it.copy(isRunning = false) }
            Timber.tag(TAG).i("Stopped app: $instanceId")
        } else if (effectiveSlot != null) {
            // 容器重启后 runningApps 为空，但 processManager 里该实例仍占着槽 ——
            // 这条分支专门释放它，否则槽只增不减（10 个用完就再也起不来）。
            processManager.releaseSlot(effectiveSlot)
            DiagnosticsHolder.stage(
                "slot",
                "stop released orphan slot=$effectiveSlot instance=$instanceId",
            )
        }
        // VM 的 killProcess 只改记录（ProcessState.KILLED），真实进程仍在 —— 必须真的杀，
        // 否则下次 LAUNCH 复用旧进程、拿不到新的 bind（2026-11-26 采 golden 时踩到）。
        val pkg = findApp(instanceId)?.packageName ?: instanceId.substringBefore('_')
        val kill = runCatching { GuestProcessStopper.stop(pkg) }
            .getOrElse { GuestProcessStopper.StopResult(emptyList(), 0) }
        Timber.tag(TAG).i("Stopped app: $instanceId (pids=${kill.pids} killed=${kill.killed})")

        // L1：stub 池按 slot 归还，否则每 slot 只够 5 次启动（`StubRegistry.resolveStub` 只借不还）。
        // 位置必须在 SIGKILL 之后：VAMS 记录已清、进程已死。
        // 守卫 1：同 slot 还有别的实例在跑就不归还（L2 未修时两实例共用 slot）。
        // 守卫 2：容器重启后 stubRegistry 可能尚未初始化。
        slotLeases.release(instanceId)
        // 用 effectiveSlot（含"runningApps 无记录但 processManager 仍占槽"的兜底），
        // 否则重启后 STOP 不会归还 stub ⇒ 每 slot 5 次启动的限制会被提前耗尽。
        if (effectiveSlot != null && ::stubRegistry.isInitialized &&
            runningApps.values.none { it == effectiveSlot }
        ) {
            stubRegistry.releaseAllStubsForSlot(effectiveSlot)
            // 三条通道：checks.log（结构化，探针读）/ debug-trace.log（Timber）/ logcat（兜底）
            DiagnosticsHolder.stage(
                "slot",
                "released stubs slot=$effectiveSlot killed=${kill.killed}/${kill.pids.size}",
            )
            DebugTrace.event(
                "l1",
                "released stubs slot=$effectiveSlot killed=${kill.killed}/${kill.pids.size}",
            )
            Timber.tag(TAG).i(
                "Released stubs for slot $effectiveSlot (killed=${kill.killed}/${kill.pids.size})"
            )
        }
        return VmResult.Success(Unit)
    }

    /**
     * Uninstall a virtual app.
     */
    fun uninstallApp(instanceId: String): VmResult<Unit> {
        ensureInitialized()

        // Stop if running
        stopApp(instanceId)

        val app = findApp(instanceId)
            ?: return VmResult.Error("App not found: $instanceId")

        try {
            // Remove data directory
            sandboxManager.deleteAppData(instanceId)

            // Remove APK
            File(app.apkPath).delete()

            // Remove icon cache (方案 A 的衍生文件；不删会随实例数累积)
            runCatching { iconCacheFile(instanceId).delete() }

            // v81: remove guard hard links for this instance (base +
            // splits share the instanceId name prefix), otherwise the
            // inode (the full APK bytes) would never be freed.
            try {
                File(virtualRoot, ".apk_guard").listFiles()
                    ?.filter { it.name.startsWith(instanceId) }
                    ?.forEach { it.delete() }
            } catch (t: Throwable) {
                Timber.tag(TAG).w(
                    "APK guard cleanup failed for $instanceId: ${t.message}"
                )
            }

            // Unregister from virtual PMS (real service)
            serviceManager.packageManager.unregisterPackage(app.packageName)

            // Unregister from Binder proxies
            if (::binderProxyManager.isInitialized) {
                binderProxyManager.unregisterVirtualApp(app.packageName)
            }

            // Unregister external storage hooks
            virtualEnvironmentHook.unregisterInstance(instanceId)

            // Release process slot
            if (app.processSlot >= 0) {
                processManager.releaseSlot(app.processSlot)
            }
            // 实例都没了，租约和 stub 记录必须一起清，否则 `byInstance` 永远查得到
            // 一条指向已删实例的租约（会变成 STALE 噪音）。
            // stub 本身按槽整批归还（同一 slot 无其它实例时才还）。
            slotLeases.release(instanceId)
            runningApps.remove(instanceId)
            shadowDetach(instanceId, "uninstall")
            if (::stubRegistry.isInitialized &&
                app.processSlot >= 0 &&
                runningApps.values.none { it == app.processSlot }
            ) {
                stubRegistry.releaseAllStubsForSlot(app.processSlot)
            }

            // Remove from installed list
            val current = _installedApps.value.toMutableList()
            current.removeAll { it.instanceId == instanceId }
            _installedApps.value = current

            // Remove saved state
            deleteSavedApp(instanceId)

            Timber.tag(TAG).i("Uninstalled: ${app.appName} ($instanceId)")
            return VmResult.Success(Unit)

        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to uninstall: $instanceId")
            return VmResult.Error("Uninstall failed: ${e.message}", e)
        }
    }

    /**
     * Get the ClassLoader for a virtual app.
     */
    fun getClassLoader(instanceId: String): ClassLoader? = classLoaders[instanceId]

    /**
     * Set up a binder interceptor on a VirtualContext that wraps GMS binders
     * in GmsBinderProxy. This ensures bindService() calls from DynamiteModule-loaded
     * GMS code (Firebase measurement, analytics, etc.) get proxied binders with
     * proper package identity rewriting.
     */
    private fun setupBinderInterceptor(
        virtualContext: com.nextvm.core.sandbox.VirtualContext,
        instanceId: String,
        guestPackageName: String
    ) {
        val gmsManager = serviceManager.gmsManager
        val bridge = gmsManager.binderBridge
        val spoofer = gmsManager.identitySpoofer
        virtualContext.setBinderInterceptor { componentName, binder, intent ->
            // Check if this binder is from a GMS service
            val targetPkg = componentName?.packageName
                ?: intent?.component?.packageName
                ?: intent?.`package`
            val isGms = targetPkg != null && (
                    targetPkg == com.nextvm.core.services.gms.GmsBinderBridge.GMS_PACKAGE ||
                    targetPkg == com.nextvm.core.services.gms.GmsBinderBridge.GSF_PACKAGE ||
                    targetPkg == com.nextvm.core.services.gms.GmsBinderBridge.PLAY_STORE_PACKAGE ||
                    targetPkg.startsWith("com.google.android.gms") ||
                    targetPkg.startsWith("com.google.firebase")
            )
            if (isGms && bridge.isInitialized()) {
                // Already a GmsBinderProxy? Don't double-wrap
                if (binder is com.nextvm.core.services.gms.GmsBinderBridge.GmsBinderProxy) {
                    binder
                } else {
                    spoofer.registerMapping(guestPackageName, instanceId)
                    com.nextvm.core.services.gms.GmsBinderBridge.GmsBinderProxy(
                        binder, guestPackageName, instanceId, bridge
                    )
                }
            } else {
                binder
            }
        }
    }

    /**
     * Expose the GMS manager for FCM routing from the app module.
     * Used by NextVmFcmService to route incoming push notifications.
     */
    fun getGmsManager() = serviceManager.gmsManager

    /**
     * Expose the currently running virtual apps.
     * Used by ActivityThreadHook to identify which instance is active.
     */
    fun getRunningApps(): Map<String, Int> = runningApps.toMap()

    /**
     * 只读：当前各 process slot 的真实状态（不回收、不归还、不启动任何东西）。
     *
     * 事实来自系统（`:pN` 进程 + 容器自己的 task）与租约表；任何异常都退化为空表。
     * [force]=false 时 250ms 内复用上次结果（连续点击不重复 binder 探测，避免 UI 卡顿）。
     */
    @Synchronized
    fun slotStatus(force: Boolean = false): List<SlotStatus> {
        val now = System.currentTimeMillis()
        if (!force && now - lastSlotStatusAtMs < SLOT_STATUS_TTL_MS) return lastSlotStatus
        val records = slotRecords()
        val result = runCatching {
            val (procs, tasks) = SlotStatusProbe.snapshot(context)
            // M3-3 读切换：租约视图 = registry 优先 + 旧租约兜底；
            // registry=N 是 registry 里的实例数，legacyOnly=M 是"只存在于旧租约"的数量
            // （M>0 ⇒ registry 覆盖不全；反向"registry 有、租约无"就是残影，应被 §3.2 的 detach 消除）
            val leases = currentLeases()
            val legacyOnly = slotLeases.all().count { l -> instanceRegistry.byInstance(l.instanceId) == null }
            DiagnosticsHolder.stage(
                "slot",
                "slot-source registry=${instanceRegistry.snapshot().size} legacyOnly=$legacyOnly " +
                    "total=${leases.size}",
            )
            SlotReconciler.reconcile(
                leases = leases,
                procs = procs,
                tasks = tasks,
                records = records,
            ).statuses
        }.getOrElse { t ->
            // 判定只读文件（logcat 会被 ROM 吞）：checks.log 的 `E slot ...` 是主进程可见证据
            val msg = "slotStatus failed: " + t.javaClass.simpleName + ": " + t.message
            DiagnosticsHolder.error("slot", msg, t)
            DebugTrace.fail("slot", msg)
            emptyList()
        }
        lastSlotStatus = result
        lastSlotStatusAtMs = now
        return result
    }

    /** 把该 task 带到前台；失败返回 false（调用方回退到"重新 startActivity"）。 */
    private fun bringTaskToFront(taskId: Int): Boolean {
        if (taskId <= 0) return false
        return runCatching {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? android.app.ActivityManager
                ?: return@runCatching false
            val task = am.appTasks.firstOrNull { it.taskInfo.taskId == taskId }
                ?: return@runCatching false
            task.moveToFront()
            true
        }.getOrElse { t ->
            DiagnosticsHolder.error(
                "slot",
                "bringToFront failed task=$taskId: " + t.javaClass.simpleName + ": " + t.message,
                t,
            )
            false
        }
    }

    /**
     * 收养"活孤儿"：无租约、有进程、且有 task（跨 guest 启动的产物）。
     *
     * 跨 guest 走的是 `ActivityBinderWrap.rewriteGuestStartIntent`，**不经过 [launchApp]**，
     * 所以目标 guest 的 `:pN` 进程起来了却没有租约（`ORPHAN`）—— 容器"不认识"它，
     * 于是它永远占着 slot，直到容器重启。这里把租约补上。
     *
     * **只补租约这一维**（三维归属：进程/租约/task 各记各的），不改 task 归属。
     * 无 task 的孤儿（进程空转 + 容器不认识）不在这里处理，留给 `closeSlot` 的手动兜底。
     *
     * @return 收养的数量
     */
    @Synchronized
    fun adoptOrphans(): Int {
        val appTasks = runCatching { SlotStatusProbe.appTasks(context) }.getOrDefault(emptyList())
        // 插桩：进入时有多少 ORPHAN、每个的 getInstanceForSlot 结果是什么。
        // 跨 guest 启动不写 processManager，所以 getInstanceForSlot 常为 null ⇒ 只能打 orphan-remains。
        val orphanSlots = slotStatus(force = true).filter { it.state == SlotState.ORPHAN }
        if (orphanSlots.isNotEmpty()) {
            val detail = orphanSlots.joinToString(",") { st ->
                val task = appTasks.firstOrNull { it.slot == st.slot }
                "slot=${st.slot}:pm=${processManager.getInstanceForSlot(st.slot) ?: "-"}" +
                    ":intent=${task?.instanceId ?: "-"}"
            }
            hookStage("adopt-scan orphans=[$detail]")
        }
        var adopted = 0
        for (st in slotStatus(force = true)) {
            if (st.state != SlotState.ORPHAN) continue
            val taskSnapshot = appTasks.firstOrNull { it.slot == st.slot }
            val stub = taskSnapshot?.topComponent
            // M3-3b：instanceId 回退链 —— processManager 没有记录时，用 task 的 baseIntent
            // （TaskSnapshot.instanceId 来自 VirtualIntentExtras.INSTANCE_ID）补上，
            // 否则 pm=- 的孤儿永远只能 orphan-remains、留给 closeSlot 手动兜底。
            val pmInstanceId = processManager.getInstanceForSlot(st.slot)
            val intentInstanceId = taskSnapshot?.instanceId
            val instanceId = pmInstanceId ?: intentInstanceId
            val via = when {
                pmInstanceId != null -> "pm"
                intentInstanceId != null -> "intent"
                else -> "-"
            }
            if (stub == null || instanceId == null) {
                hookStage(
                    "orphan-remains slot=${st.slot} pid=${st.pid} " +
                        "taskStub=${stub ?: "-"} pmInstance=${pmInstanceId ?: "-"} " +
                        "intentInstance=${intentInstanceId ?: "-"}",
                )
                continue
            }
            slotLeases.acquire(st.slot, instanceId, stub)
            // 孤儿的 stub 有 Activity 指向它（topComponent 就是证据）⇒ 它本来就"在用"。
            // 不记的话 candidatesFor 会把它当空闲，后续借给新窗口 ⇒ 同 affinity ⇒ 折叠。
            runCatching { stubRegistry.markInUse(stub) }
            runningApps[instanceId] = st.slot
            updateAppState(instanceId) { it.copy(isRunning = true) }
            shadowAttach(
                instanceId,
                findApp(instanceId)?.packageName ?: instanceId.substringBefore('_'),
                st.slot,
                stub,
                "adopt",
            )
            adopted++
            hookStage(
                "adopted orphan slot=${st.slot} instance=$instanceId stub=$stub pid=${st.pid} via=$via",
            )
        }
        return adopted    }

    /**
     * 钩子/生命周期打点：**双写**。
     *
     * `DiagnosticsHolder.stage` 只写"装了 sink 的进程"（容器主进程）的 `checks.log`；
     * 而 `onGuestStarted` 回调、`adoptOrphans` 都可能跑在 **guest 进程**（`:pN`），那里没有 sink
     * ⇒ 2026-12-10 实测 `cb=true` 却看不到 `guest-started`。
     * `Timber` 走 DebugTrace 落 `debug-trace.log`（绝对路径），跨进程可见。
     *
     * **两个都写，才保证不管在哪个进程都能看到。**
     */
    private fun hookStage(msg: String) {
        Timber.tag(TAG).i("hook %s", msg)
        runCatching { DiagnosticsHolder.stage("hook", msg) }
    }

    private fun hookError(msg: String, cause: Throwable) {
        Timber.tag(TAG).w(cause, "hook %s", msg)
        runCatching { DiagnosticsHolder.error("hook", msg, cause) }
    }

    // ---- M3-2 影子双写：只写 `instanceRegistry`，**不参与任何判断**（读仍走旧状态） ----
    // 判据：新增 shadow-* 打点后，行为与 golden 逐字不变；影子快照与旧状态一致。

    private fun shadowAttach(
        instanceId: String,
        packageName: String,
        slot: Int,
        stub: String?,
        source: String,
    ) {
        var runtime = instanceRegistry.attach(instanceId, packageName, slot)
        // 自愈：attach 幂等会返回既有记录；若它的 slot 与本次不同（旧会话被 dropLease 丢弃过、
        // 但没 detach），说明 registry 残留了旧 slot ⇒ 重建，避免读切换后把实例算到错的槽。
        if (runtime.slot != slot) {
            instanceRegistry.detach(instanceId)
            runtime = instanceRegistry.attach(instanceId, packageName, slot)
            hookStage("shadow-reattach instance=$instanceId from=${runtime.slot} to=$slot")
        }
        // claimStub 返回 null = 该 stub 已登记在别的实例名下（影子阶段的冲突信号，不影响行为）
        val claimed = stub?.let { instanceRegistry.claimStub(instanceId, listOf(it)) }
        hookStage(
            "shadow-attach src=$source instance=$instanceId slot=${runtime.slot} " +
                "stub=${stub ?: "-"} claimed=${claimed ?: "CONFLICT"} " +
                "stubs=${instanceRegistry.stubsOfInstance(instanceId).size}",
        )
    }

    private fun shadowDetach(instanceId: String, source: String) {
        val was = instanceRegistry.detach(instanceId)
        hookStage("shadow-detach src=$source instance=$instanceId was=${was?.slot ?: "-"}")
    }

    // ---- M3-3 读切换：状态查询以 registry 为主，registry 为空时回退旧租约 ----

    /**
     * 租约视图（M3-3 读切换）：**registry 优先 + 旧租约兜底合并**。
     *
     * 不能直接替换：registry 只覆盖"本次启动/收养过的实例"，而容器重启后
     * `loadInstalledApps` 不会 attach ⇒ 磁盘上仍有租约的实例（正是 STALE 要清理的那批）
     * 只存在于 `slotLeases`。直接替换会让它们从判定里消失 ⇒ STALE 永不回收。
     */
    private fun currentLeases(): List<SlotLease> {
        val fromRegistry = instanceRegistry.snapshot().map { rt ->
            SlotLease(
                slot = rt.slot,
                instanceId = rt.instanceId,
                stubClassName = rt.stubs.firstOrNull() ?: "",
                acquiredAtMs = rt.attachedAtMs,
                taskId = rt.taskId,
            )
        }
        val covered = fromRegistry.mapTo(HashSet()) { it.instanceId }
        val legacy = slotLeases.all().filter { it.instanceId !in covered }
        return fromRegistry + legacy
    }

    /** 实例记录：registry 与 `runningApps` 的并集（registry 认识但 runningApps 漏掉的也要能查到包名）。 */
    private fun slotRecords(): List<RecordSnapshot> {
        val ids = LinkedHashSet<String>()
        ids += instanceRegistry.snapshot().map { it.instanceId }
        ids += runningApps.keys
        return ids.mapNotNull { id -> findApp(id)?.let { RecordSnapshot(id, it.packageName) } }
    }

    /**
     * **唯一的钩子绑定入口**：把本引擎的回调/路由挂到其它对象上。
     *
     * 调用位置固定为 `initialize()` 的 **Step 5.5 之后**（`BinderProxyManager.installAllProxies()` 之后），
     * 因为 `ActivityManagerProxy.activeInstance` 是在它的 `init {}` 里 set 的；更早绑定时
     * `?.let` 会静默跳过 —— 2026-12-10 实测过一次，查了三轮才定位（`记录-20261203` §17.11）。
     *
     * **只收"能收的"**：以下 4 个注入受各自 Step 顺序约束，仍留在 `initialize()` 原位，**不要挪进来**：
     * - `DiagnosticsHolder.install(...)` —— 必须最早（Step 1 附近，否则前面的 stage 全丢）
     * - `ActivityBinderWrap.install(context)` —— 必须在 AMS binder 注入前
     * - `contentResolverProxy.install(context)` —— Step 6，依赖 `serviceManager` 已就绪
     * - `ActivityThreadHook.install()` —— Step 15，必须晚于全部 service/proxy
     *
     * 每次绑定都打 `bind-*` 打点（双写），注入失败能在 `checks.log` / `debug-trace.log` 一眼看到。
     * 静态守卫见 `tools/lint/check-injection-points.mjs`。
     */
    private fun bindEngineHooks() {
        // --- ActivityManagerProxy（两个回调）---
        val amProxy = ActivityManagerProxy.activeInstance
        hookStage("bind-begin proxy=${amProxy != null}")

        // fold-retry 的替代 stub 必须从**空闲池**里选（旧实现是算术 +1，会撞占用）。
        amProxy?.stubAllocator = { current ->
            SlotReconciler.parseSlotFromStubClass(current)?.let { slot ->
                stubRegistry.candidatesFor(slot, "standard")
                    .firstOrNull { it != current }
                    ?.also { stubRegistry.markInUse(it) }
            }
        }
        hookStage("bind stubAllocator=${amProxy?.stubAllocator != null}")

        // 跨 guest 启动成功后（REWRITTEN + result==0/3）做两件事：
        // ① markInUse(stub)：这条路径不经过 launchApp，inUseStubs 原本不会记它 ⇒
        //    candidatesFor 会把"正在被用户看的 stub"当成空闲，是 stub 冲突的根。
        // ② 防抖后异步 adoptOrphans()：跨 guest 启动不经过 launchApp，孤儿不会在那条路上被收养；
        //    异步是因为 Binder 热路径不能读 /proc 与 AMS task 列表。
        amProxy?.onGuestStarted = { stub ->
            hookStage("guest-started stub=$stub")
            runCatching { stubRegistry.markInUse(stub) }
                .onFailure { hookError("markInUse failed: $stub", it) }
            val now = android.os.SystemClock.elapsedRealtime()
            if (now - lastOrphanAdoptMs >= ORPHAN_ADOPT_MIN_INTERVAL_MS) {
                lastOrphanAdoptMs = now
                runCatching {
                    Thread({
                        runCatching { adoptOrphans() }.onFailure {
                            Timber.tag(TAG).w(it, "adoptOrphans (post-guest-start) failed")
                        }
                    }, "adopt-orphans").start()
                }
            }
        }
        hookStage("bind onGuestStarted=${amProxy?.onGuestStarted != null}")

        // --- GMS router（原 Step 5.6 / 5.7）---
        binderProxyManager.setGmsRouter(serviceManager.gmsManager)
        Timber.tag(TAG).d("GMS service router connected to Binder proxy")
        systemServiceProxyManager.setGmsRouter(serviceManager.gmsManager)
        Timber.tag(TAG).d("GMS service router connected to SystemServiceProxy (account isolation)")
    }

    /**
     * 自动回收 STALE（有租约、进程已不在）：释放租约/stub/记录，**不杀进程、不动 task**。
     *
     * @return 回收的会话数。
     */
    @Synchronized
    fun reconcileSlots(): Int {
        // 先收养"活孤儿"（无租约但有进程 + 有 task），再回收 STALE。
        // 顺序很重要：收养后 ORPHAN → RUNNING，避免被后面的判定当成可回收对象。
        val adopted = runCatching { adoptOrphans() }.getOrElse { 0 }
        val plan = runCatching {
            val records = slotRecords()
            val (procs, tasks) = SlotStatusProbe.snapshot(context)
            SlotReconciler.reconcile(
                leases = currentLeases(),
                procs = procs,
                tasks = tasks,
                records = records,
            )
        }.getOrElse { t ->
            DiagnosticsHolder.error("slot", "reconcileSlots failed: " + t.javaClass.simpleName, t)
            return 0
        }
        if (plan.releaseLeases.isEmpty() && plan.releaseStubsForSlots.isEmpty()) return 0
        // **三阶段顺序，三个依赖互相冲突，只能这样排：**
        //  阶段1 清 task：`closeWindowsOfSlot` → `slotStatus` → `SlotReconciler` 要靠**租约**才判得出 STALE
        //        （无租约 + 无进程 = 不加入 statuses），所以必须最先做。
        //        stub 归还也要在清 task 之后：stub 一旦归还，下次 LAUNCH 可能分配到同一个 stub
        //        Activity，而它的 TaskRecord 还在栈顶 ⇒ START_DELIVERED_TO_TOP(3) ⇒ 静默失败。
        //  阶段2 释放租约/内存态：必须在阶段3之前，否则 `runningApps.values.none { it == slot }`
        //        永远不成立（STALE 实例此时还映射着该 slot）⇒ stub 从不归还。
        //  阶段3 归还 stub + 释放槽位：此时守卫才成立。
        val closedBySlot = plan.releaseStubsForSlots.associateWith { slot ->
            runCatching { closeWindowsOfSlot(slot) }.getOrDefault(0)
        }
        for (lease in plan.releaseLeases) {
            slotLeases.release(lease.instanceId)
            runningApps.remove(lease.instanceId)
            // M3-3 修正：回收 STALE 时必须同步 detach registry，否则残留为"幽灵实例"
            shadowDetach(lease.instanceId, "reclaim")
            updateAppState(lease.instanceId) { it.copy(isRunning = false) }
        }
        for (slot in plan.releaseStubsForSlots) {
            val closed = closedBySlot[slot] ?: 0
            DiagnosticsHolder.stage("slot", "reconcile cleanup-slot slot=$slot closedTasks=$closed")
            if (!::stubRegistry.isInitialized || runningApps.values.any { it == slot }) continue
            stubRegistry.releaseAllStubsForSlot(slot)
            processManager.releaseSlot(slot)
            DiagnosticsHolder.stage(
                "slot",
                "reconcile reclaimed slot=$slot stubs+slot freed closedTasks=$closed",
            )
        }
        DiagnosticsHolder.stage(
            "slot",
            "reclaimed stale leases=${plan.releaseLeases.size} slots=${plan.releaseStubsForSlots} " +
                "adopted=$adopted",
        )
        return plan.releaseLeases.size
    }

    /** L1 关一个窗口（= 一个 AMS task）：只清它，不杀进程；归还它独占的 stub。 */
    fun closeWindow(taskId: Int): Boolean {
        if (taskId <= 0) return false
        // 清掉之前先记下它用的是哪个 stub —— finishAndRemoveTask 之后就查不到了
        val stubOfTask = runCatching { SlotStatusProbe.appTasks(context) }
            .getOrDefault(emptyList())
            .firstOrNull { it.taskId == taskId }
            ?.topComponent
        val ok = runCatching {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? android.app.ActivityManager
                ?: return@runCatching false
            val task = am.appTasks.firstOrNull { it.taskInfo.taskId == taskId }
                ?: return@runCatching false
            task.finishAndRemoveTask()
            DiagnosticsHolder.stage("slot", "closed task=$taskId stub=${stubOfTask ?: "-"}")
            true
        }.getOrElse { t ->
            DiagnosticsHolder.error(
                "slot",
                "closeWindow failed task=$taskId: " + t.javaClass.simpleName,
                t,
            )
            false
        }
        if (ok) releaseStubIfUnused(stubOfTask)
        return ok
    }

    /**
     * 归还一个**已无 task 指向**的 stub（stub 占用 + 租约记录必须成对清）。
     *
     * 成对的理由：若只归还 stub 不作废租约，租约会指向一个可能被别的会话借走的 stub 类
     * ⇒ 两个会话共用同一 `taskAffinity` ⇒ AMS 折叠进同一个 task。
     */
    private fun releaseStubIfUnused(stubClass: String?) {
        if (stubClass.isNullOrBlank() || !::stubRegistry.isInitialized) return
        val stillUsed = runCatching { SlotStatusProbe.appTasks(context) }
            .getOrDefault(emptyList())
            .any { it.topComponent == stubClass }
        if (stillUsed) return
        stubRegistry.releaseStub(stubClass)
        val lease = slotLeases.releaseStub(stubClass)
        DiagnosticsHolder.stage(
            "slot",
            "released stub=$stubClass leaseSlot=${lease?.slot ?: "-"} " +
                "instance=${lease?.instanceId ?: "-"}",
        )
    }

    /**
     * 关闭某**实例**的全部 task（逐个清；**不杀进程**）。返回关闭数量。
     *
     * 判据是 **`instanceId`**（`Intent` 里的 `INSTANCE_ID` extra），**不是 slot / 类名**：
     * stub 类名和 `taskAffinity` 都会因为 `FLAG_ACTIVITY_NEW_TASK` 被清掉而错位
     * （`ActivityBinderWrap:422`），实测出现过 `Task(p1.s00)` 里装 `P0$Standard00`。
     * 只有 `INSTANCE_ID` 是"实例"的权威键。见
     * `docs/输出/记录/记录-20261203-槽位与路由缺陷.md` §十。
     *
     * 多任务场景：本方法是"关掉该实例的全部窗口"（L1）；要连进程一起停用 [stopApp]。
     */
    @Synchronized
    fun closeWindowsOfInstance(instanceId: String): Int {
        if (instanceId.isBlank()) return 0
        val refs = runCatching { SlotStatusProbe.appTasks(context) }.getOrDefault(emptyList())
            .filter { it.instanceId == instanceId }
            .map { it.taskId }
            .distinct()
        val closed = refs.count { closeWindow(it) }
        DiagnosticsHolder.stage(
            "slot",
            "close-windows-of-instance instance=$instanceId found=${refs.size} closed=$closed",
        )
        return closed
    }

    /**
     * L1 按 slot 关掉它的全部窗口（内部用；`reconcileSlots` 清 STALE 时调）。
     *
     * 先按 `instanceId` 清，**清到 0 个时退回按 taskRefs 清**：`CONFLICT` 场景下 task 的
     * `baseIntent` 被后来者覆盖，它的 `instanceId` 与租约对不上（实测 slot 0 租约是 via，
     * task 却是 probe 的），此时 [closeWindowsOfInstance] 匹配不到任何 task。
     * 若直接 return，兜底永远到不了 ⇒ 残留 task 永久留着 ⇒ 下次 LAUNCH 又 `code=3`。
     * 见 `docs/输出/记录/记录-20261203-槽位与路由缺陷.md` §十一。
     */
    @Synchronized
    fun closeWindowsOfSlot(slot: Int): Int {
        val st = slotStatus(force = true).firstOrNull { it.slot == slot }
        val instanceId = st?.instanceId
        DiagnosticsHolder.stage(
            "slot",
            "close-windows-of-slot-enter slot=$slot state=${st?.state} " +
                "instance=${instanceId ?: "-"} tasks=${st?.tasks?.size ?: -1}",
        )
        if (!instanceId.isNullOrBlank()) {
            val byInstance = closeWindowsOfInstance(instanceId)
            DiagnosticsHolder.stage(
                "slot",
                "close-windows-of-slot-byInstance slot=$slot instance=$instanceId closed=$byInstance",
            )
            if (byInstance > 0) return byInstance
        }
        val targets = st?.tasks?.map { it.taskId } ?: return 0
        DiagnosticsHolder.stage("slot", "close-windows-of-slot-fallback slot=$slot tasks=${targets.size}")
        val closed = targets.count { closeWindow(it) }
        DiagnosticsHolder.stage("slot", "close-windows-of-slot-fallback-result slot=$slot closed=$closed")
        return closed
    }

    /**
     * L2 **用户"清理槽位"**：停掉该槽的实例（清窗口 → 杀进程 → 释放槽位/租约/stub）。
     *
     * 用户 2026-12-08 定：「用户在 UI 上点的关闭是明确指令，执行到底」；
     * guest 内按返回键不走这里（那条路径由 `SessionReusePolicy` 走 `REUSE_STUB`，进程留着）。
     *
     * 委托 [stopApp] 而不是重写一遍：L2 只能有一份实现，否则必然分叉。
     */
    @Synchronized
    fun closeSlot(slot: Int): Int {
        val instanceId = slotStatus(force = true).firstOrNull { it.slot == slot }?.instanceId
        if (!instanceId.isNullOrBlank()) {
            val ok = stopApp(instanceId) is VmResult.Success
            DiagnosticsHolder.stage("slot", "close-slot slot=$slot instance=$instanceId stopped=$ok")
            return if (ok) 1 else 0
        }
        // 兜底（ORPHAN / CONFLICT：无 instanceId，只知道 slot）：清窗口 + 还 stub + 释放槽位。
        // 进程无从杀 —— GuestProcessStopper 要 pkg，此状态 packageName 为 null。
        val targets = slotStatus(force = true).firstOrNull { it.slot == slot }?.tasks?.map { it.taskId }
            ?: return 0
        val closed = targets.count { closeWindow(it) }
        if (::stubRegistry.isInitialized) stubRegistry.releaseAllStubsForSlot(slot)
        processManager.releaseSlot(slot)
        // M3-3 修正：兜底清槽时，registry 里挂在该 slot 的实例也要注销，否则读切换后仍是幽灵
        instanceRegistry.snapshot()
            .filter { it.slot == slot }
            .forEach { shadowDetach(it.instanceId, "close-slot-fallback") }
        DiagnosticsHolder.stage(
            "slot",
            "close-slot-fallback slot=$slot closedTasks=$closed (no instanceId)",
        )
        return closed
    }

    /**
     * 把该实例的窗口切到前台。`taskId` 传 0 时取该实例的**第一个**窗口。
     *
     * 多窗口精确选择（按 `lastActiveTime` 挑最近活动的那个）排在"多任务适配"，见
     * `计划-第二阶段-进程与生命周期治理.md` §13.2 P3，本轮不做。
     *
     * @return 实际切到前台的 taskId；0 = 失败（无租约 / 无窗口 / moveToFront 失败）
     */
    @Synchronized
    fun bringToFront(instanceId: String, taskId: Int = 0): Int {
        val lease = slotLeases.byInstance(instanceId)
        if (lease == null) {
            DiagnosticsHolder.stage("slot", "bringToFront no-lease instance=$instanceId")
            return 0
        }
        val st = slotStatus(force = true).firstOrNull {
            it.slot == lease.slot && it.instanceId == instanceId
        }
        val target = if (taskId > 0) taskId else st?.taskId ?: 0
        val ok = bringTaskToFront(target)
        // UI 的"Bring to front"成败必须落盘：否则按钮只弹提示、看不出到底有没有生效
        DiagnosticsHolder.stage(
            "slot",
            "bringToFront instance=$instanceId slot=${lease.slot} " +
                "task=$target candidates=${st?.tasks?.map { it.taskId }} requested=$taskId ok=$ok",
        )
        return if (ok) target else 0
    }

    /**
     * Deliver an FCM message intent to a specific virtual app instance.
     * Called by NextVmFcmService after routing determines the target instance.
     *
     * If the instance is currently running, the intent is sent via startService()
     * targeting the virtual stub service in the instance's process slot.
     * If the instance is offline, the message is queued in GmsFcmProxy.
     */
    fun deliverFcmToInstance(instanceId: String, deliveryIntent: android.content.Intent) {
        val app = findApp(instanceId)

        if (app == null) {
            Timber.tag(TAG).w("FCM delivery: no app found for instance $instanceId")
            return
        }

        val isRunning = runningApps.containsKey(instanceId)

        if (isRunning) {
            // App is running — deliver directly via broadcast within the virtual process
            try {
                val intent = android.content.Intent(deliveryIntent).apply {
                    // Route to the StubService in the correct process slot so the
                    // VirtualServiceLifecycleManager can forward to the guest's
                    // FirebaseMessagingService-equivalent receiver
                    setClassName(context.packageName,
                        "com.nextvm.app.stub.StubService\$P${app.processSlot}\$S00")
                    addFlags(android.content.Intent.FLAG_INCLUDE_STOPPED_PACKAGES)
                }
                context.startService(intent)
                Timber.tag(TAG).d("FCM delivered to running instance $instanceId (slot=${app.processSlot})")
            } catch (e: Exception) {
                Timber.tag(TAG).e(e, "FCM direct delivery failed for $instanceId")
                // Queue as fallback
                queueFcmForOfflineInstance(instanceId, deliveryIntent)
            }
        } else {
            // App is not running — queue the message
            queueFcmForOfflineInstance(instanceId, deliveryIntent)
        }
    }

    private fun queueFcmForOfflineInstance(instanceId: String, deliveryIntent: android.content.Intent) {
        try {
            val fcmProxy = getGmsManager().fcmProxy

            // Extract message data from the delivery intent
            val data = mutableMapOf<String, String>()
            deliveryIntent.extras?.keySet()?.forEach { key ->
                val value = deliveryIntent.getStringExtra(key)
                if (value != null) data[key] = value
            }

            val message = com.nextvm.core.services.gms.GmsFcmProxy.FcmMessage(
                from = deliveryIntent.getStringExtra("from") ?: "",
                to = deliveryIntent.getStringExtra("google.message_id") ?: "",
                messageId = deliveryIntent.getStringExtra("google.message_id") ?: "",
                data = data,
                notification = null
            )

            fcmProxy.queueMessage(instanceId, message)
            Timber.tag(TAG).d("FCM queued for offline instance $instanceId")
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to queue FCM for $instanceId")
        }
    }

    /**
     * Get or create the ClassLoader for a virtual app (used lazily in child processes).
     */
    fun getOrCreateClassLoader(instanceId: String, apkPath: String): ClassLoader {
        // v138: ensure native hooks are installed synchronously BEFORE
        // building any classloader. initNativeHooks runs on VE.initialize's
        // background thread and was unsynchronized, so the first
        // getOrCreateClassLoader could run while native was not ready:
        // Kotlin rules registered but native map empty -> synthetic APK
        // open failed -> empty DexPathList (v136/v137 crashes). init is
        // now @Synchronized and idempotent: already initialized returns
        // immediately, otherwise it installs here on the calling thread.
        try {
            nativeHookBridge.initNativeHooks(context)
        } catch (e: Exception) {
            Timber.tag(TAG).w("v138 native init failed: ${e.message}")
        }
        // v137 path fidelity: register the file-I/O redirections BEFORE
        // any classloader is built. v136 registered them later in
        // ensureGuestApplicationBooted (bind time), but the framework
        // classloader is built from the synthetic sourceDir here — before
        // the rules existed — so the DexPathList came out empty and was
        // cached, crashing StartPageActivity with ClassNotFoundException.
        // This covers every caller (ATHook + boot); registration is
        // idempotent (same keys overwritten).
        findApp(instanceId)?.let { app ->
            if (VirtualConstants.isPathFidelityGuest(app.packageName)) {
                try {
                    nativeHookBridge.setupPathFidelityRedirections(
                        app.packageName,
                        instanceId,
                        sandboxManager.getAppDir(instanceId).absolutePath,
                        apkPath
                    )
                } catch (e: Exception) {
                    Timber.tag(TAG).w("v137-pathfidelity setup failed: ${e.message}")
                }
            }
        }
        // v139 probe: record redirect state BEFORE any classloader is
        // built. Written to a dedicated file (not GuestBreadcrumb, whose
        // log() drops lines before begin()) so it survives the crash that
        // follows when the DexPathList comes out empty. cached=false on
        // the first call marks the build this probe precedes.
        findApp(instanceId)?.let { app ->
            if (VirtualConstants.isPathFidelityGuest(app.packageName)) {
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
                    val filesDir = java.io.File(sandboxManager.getAppDir(instanceId), "files")
                    filesDir.mkdirs()
                    DiagOutput.appendIn(
                        filesDir, DiagFiles.v139Probe(),
                        "cached=${classLoaders.containsKey(instanceId)} " +
                        "nativeAvailable=${nativeHookBridge.isNativeAvailable()} " +
                        "nativeCount=${nativeHookBridge.getNativeRedirectCount()} " +
                        "kotlinRules=${nativeHookBridge.getPathRedirectSnapshot()} " +
                        "synth=$synth synthOpen=$synthOpen apkPath=$apkPath realOpen=$realOpen\n"
                    )
                } catch (e: Exception) {
                    Timber.tag(TAG).w("v139 probe failed: ${e.message}")
                }
            }
        }
        return classLoaders.getOrPut(instanceId) {
            if (!::virtualRoot.isInitialized) {
                // Use the SAME path as createVirtualDirectories() to avoid path mismatch
                virtualRoot = File(context.filesDir, VirtualConstants.VIRTUAL_DIR)
                virtualRoot.mkdirs()
            }
            val app = findApp(instanceId)
            val frameworkCl = app?.let { createFrameworkClassLoader(it) }
            val cl = frameworkCl ?: VirtualClassLoader.createClassLoader(
                apkPath = apkPath,
                instanceId = instanceId,
                parentDir = virtualRoot,
                prebuiltLibrarySearchPath = app?.librarySearchPath?.ifEmpty { null },
                splitApkPaths = app?.splitApkPaths ?: emptyList()
            )
            val pkg = app?.packageName ?: instanceId.substringBefore('_')
            GuestClassLoaderRegistry.register(pkg, instanceId, cl)
            cl
        }
    }

    /**
     * Build the guest ClassLoader through the framework's own LoadedApk
     * machinery (ActivityThread.getPackageInfoNoCheck ->
     * LoadedApk.getClassLoader) instead of a hand-assembled
     * PathClassLoader.
     *
     * A manually constructed PathClassLoader differs from a
     * framework-built one in ways native code can observe: its
     * shared-library fields start out null (patched afterwards with
     * Unsafe), its linker namespace is created by hand with hand-picked
     * arguments, and its DexPathList is assembled outside
     * ApplicationLoaders/ClassLoaderFactory. Strong packers whose ART
     * hooks walk these structures (SecNeo's DexFileLoader) are the
     * suspected victims. This path makes the guest's class-loader
     * object graph identical in construction to a real app's.
     *
     * Returns null on any failure; the caller falls back to the manual
     * VirtualClassLoader path.
     */
    /** Framework LoadedApk per guest instance (android.app.LoadedApk, kept as Any). */
    private val frameworkLoadedApks = mutableMapOf<String, Any>()

    /** The framework LoadedApk created for this instance, if the framework path engaged. */
    fun frameworkLoadedApkFor(instanceId: String): Any? = frameworkLoadedApks[instanceId]

    /**
     * Obtain (and cache) the framework LoadedApk for a guest via
     * ActivityThread.getPackageInfoNoCheck on the guest's
     * ApplicationInfo. Returns null on any failure.
     */
    private fun createFrameworkLoadedApk(app: VirtualApp): Any? {
        frameworkLoadedApks[app.instanceId]?.let { cached ->
            GuestBreadcrumb.log(
                "createFrameworkLoadedApk cache hit pkg=${app.packageName} " +
                    loadedApkWitness(cached)
            )
            return cached
        }
        return try {
            val baseInfo = serviceManager.packageManager.getApplicationInfo(app.packageName)
                ?: return null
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
                    // LoadedApk walks splitNames in lockstep with
                    // splitSourceDirs; the VPMS copy leaves it null,
                    // which NPEs inside LoadedApk.getClassLoader for
                    // split guests. Prefer the install-parse names.
                    splitNames = serviceManager.packageManager
                        .getRecord(app.packageName)?.packageInfo?.splitNames
                        ?: app.splitApkPaths.map { path ->
                            path.substringAfterLast('/')
                                .removeSuffix(".apk")
                                .substringAfter("_split_", "")
                        }.toTypedArray()
                }
                uid = android.os.Process.myUid()
                deviceProtectedDataDir = dataDir
                // v142: the v136 framework-info spoof is REVERTED. A
                // synthetic sourceDir breaks native code that libart loads
                // without GOT patching (libart lives in a linker namespace
                // the patch pass never enumerates — v139/v141): its dex
                // opens bypass the redirect (empty DexPathList) and its
                // direct native loads crash in .so init. So the framework
                // LoadedApk keeps the real sandbox paths above (v135
                // behavior, bootable), while the Java-layer getters
                // (VirtualContext/PM/VAM, v135) still report synthetic
                // paths — the face tap now tests the Java-level path
                // hypothesis against a working guest.
                // LoadedApk.makeApplication() instantiates
                // ApplicationInfo.className; the VPMS copies leave it
                // null, which silently substitutes a default
                // android.app.Application — a packer's stub Application
                // would then never run at all. The install parse stored
                // the real manifest application class on the VirtualApp.
                if (app.applicationClassName != null) {
                    className = app.applicationClassName
                }
            }
            val atClass = Class.forName("android.app.ActivityThread")
            val activityThread = atClass.getMethod("currentActivityThread").invoke(null)
                ?: return null
            val compatClass = Class.forName("android.content.res.CompatibilityInfo")
            val compat = compatClass.getField("DEFAULT_COMPATIBILITY_INFO").get(null)
            GuestBreadcrumb.log(
                "createFrameworkLoadedApk call pkg=${app.packageName} appInfo.packageName=" +
                    appInfo.packageName + " appInfo.className=" + appInfo.className +
                    " appInfo.sourceDir=" + appInfo.sourceDir
            )
            val loadedApk = atClass
                .getMethod("getPackageInfoNoCheck", ApplicationInfo::class.java, compatClass)
                .invoke(activityThread, appInfo, compat)
                ?: return null
            GuestBreadcrumb.log(
                "createFrameworkLoadedApk result " + loadedApkWitness(loadedApk) +
                    mPackagesWitness(app.packageName)
            )
            frameworkLoadedApks[app.instanceId] = loadedApk
            loadedApk
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "Framework LoadedApk failed for ${app.packageName}")
            null
        }
    }

    /**
     * v52 diagnostic: compact identity summary of a framework LoadedApk
     * (identity hash + package fields + whether an Application is
     * already attached). Never throws.
     */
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

    /**
     * v52 diagnostic: identity hashes of the LoadedApks currently
     * registered in ActivityThread.mPackages under the guest and host
     * package names. Never throws.
     */
    private fun mPackagesWitness(guestPkg: String): String {
        return try {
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
            " mPackages[guest]=#" + refHash(guestPkg) +
                " mPackages[host]=#" + refHash(context.packageName)
        } catch (e: Exception) {
            " mPackages=<error ${e.javaClass.simpleName}>"
        }
    }

    private fun createFrameworkClassLoader(app: VirtualApp): ClassLoader? {
        return try {
            val loadedApk = createFrameworkLoadedApk(app) ?: return null
            // v143: the v140 preset is REMOVED. It built a PathClassLoader
            // whose parent was the engine's own (host) classloader, and
            // v142 died on a same-package cross-loader split at the first
            // AppCompat UI (privacy dialog): AppCompatDrawableManager from
            // the shell's in-memory dex could not access package-private
            // ResourceManagerInternal.getDrawable, i.e. the two classes
            // landed under different loaders (IllegalAccessError). The
            // preset was only ever needed because the framework sourceDir
            // was synthetic (v139: ART dex opens bypass the redirect); v142
            // restored the framework sourceDir to the real sandbox APK, so
            // the framework's own getClassLoader() below now builds a
            // normal DexPathList — the v135 loader configuration, which
            // had no such split. If the dialog survives, the preset was
            // the splitter; if the same error recurs, the split is in the
            // in-memory dex loading itself.
            val classLoader = loadedApk.javaClass.getMethod("getClassLoader")
                .invoke(loadedApk) as? ClassLoader
                ?: return null
            Timber.tag(TAG).i(
                "Framework LoadedApk classloader for ${app.packageName}: " +
                    "${classLoader.javaClass.name}, parents: ${parentChainOf(classLoader)}"
            )
            classLoader
        } catch (e: Exception) {
            Timber.tag(TAG).w(
                e,
                "Framework classloader failed for ${app.packageName}, falling back to manual"
            )
            null
        }
    }

    private fun parentChainOf(classLoader: ClassLoader): String {
        val names = mutableListOf<String>()
        var current: ClassLoader? = classLoader.parent
        while (current != null) {
            names.add(current.javaClass.simpleName)
            current = current.parent
        }
        return names.joinToString(" -> ")
    }

    /**
     * Get a VirtualApp by instance ID.
     */
    fun findApp(instanceId: String): VirtualApp? =
        _installedApps.value.find { it.instanceId == instanceId }

    /**
     * Get a VirtualApp by package name.
     */
    fun findAppByPackage(packageName: String): VirtualApp? =
        _installedApps.value.find { it.packageName == packageName }

    /**
     * Find a VirtualApp by matching its ClassLoader.
     * Used to resolve the instanceId when an Activity is created by internal
     * navigation (e.g., Play Store launching AssetBrowserActivity internally)
     * without going through the stub system.
     */
    fun findAppByClassLoader(classLoader: ClassLoader): VirtualApp? {
        for ((instanceId, cl) in classLoaders) {
            if (cl === classLoader) {
                return findApp(instanceId)
            }
        }
        return null
    }

    /**
     * Check if a package name belongs to a virtual app.
     * Delegates to VirtualPackageManagerService (real service).
     */
    fun isVirtualPackage(packageName: String): Boolean =
        serviceManager.isVirtualPackage(packageName)

    /**
     * Resolve an activity name to its real class, handling activity-aliases.
     * If the named activity is an alias (has targetActivity set), returns the real target.
     * Otherwise returns the original name unchanged.
     */
    fun resolveActivityAlias(packageName: String, activityName: String): String =
        serviceManager.packageManager.resolveActivityClass(packageName, activityName)

    /**
     * Get the instance ID for a running app by process slot.
     */
    fun getInstanceIdForSlot(slot: Int): String? =
        runningApps.entries.find { it.value == slot }?.key

    /**
     * Convenience: get list of installed apps (snapshot).
     * Used by ViewModels that don't observe the StateFlow.
     */
    fun getInstalledApps(): List<VirtualApp> = _installedApps.value

    /**
     * 诊断快照（**只读**）：把"三个真相"并排输出，用于定位槽位/会话缺陷。
     *
     * 三个真相：① `VirtualApp.processSlot`（JSON 持久化的旧值）
     * ② `processManager` 的实际分配 ③ `slotLeases` 的租约。
     * 任一不一致都会让 `LaunchInput.slot` / `stubCandidates` 指错。
     * 见 `docs/计划/计划-第二阶段-槽位缺陷与代理拆分.md` §七/§八。
     */
    fun debugSlotSnapshot(): List<String> {
        val out = mutableListOf<String>()
        val pmSlots = runCatching { processManager.getAllSlots() }.getOrNull().orEmpty()
        val pmByInstance = pmSlots.filter { !it.assignedInstanceId.isNullOrEmpty() }
            .associate { it.assignedInstanceId to it.slotIndex }
        val leases = runCatching { slotLeases.all() }.getOrNull().orEmpty()
        val leaseByInstance = leases.associateBy { it.instanceId }
        _installedApps.value.forEach { app ->
            val pmSlot = pmByInstance[app.instanceId]
            val lease = leaseByInstance[app.instanceId]
            out.add(
                "slotdbg instance=${app.instanceId} pkg=${app.packageName} " +
                    "jsonSlot=${app.processSlot} pmSlot=${pmSlot ?: "-"} " +
                    "leaseSlot=${lease?.slot ?: "-"} " +
                    "leaseStub=${lease?.stubClassName ?: "-"} " +
                    "running=${app.isRunning}"
            )
        }
        out.add("slotdbg pmOccupied=${pmSlots.count { it.isOccupied }}/${pmSlots.size} leases=${leases.size}")
        return out
    }

    /**
     * Convenience: get current engine status.
     */
    fun getEngineStatus(): EngineStatus = _status.value

    /**
     * Launch a virtual app by package name (finds first matching instance).
     */
    fun launchAppByPackage(packageName: String, activityName: String? = null): VmResult<Unit> {
        val app = findAppByPackage(packageName)
            ?: return VmResult.Error("No virtual app found for package: $packageName")
        return launchApp(app.instanceId, activityName)
    }

    /**
     * Uninstall a virtual app by package name (removes first matching instance).
     */
    fun uninstallAppByPackage(packageName: String): VmResult<Unit> {
        val app = findAppByPackage(packageName)
            ?: return VmResult.Error("No virtual app found for package: $packageName")
        return uninstallApp(app.instanceId)
    }

    // === Private helpers ===

    private fun ensureInitialized() {
        if (_status.value == EngineStatus.READY) return

        if (_status.value == EngineStatus.INITIALIZING) {
            // Wait for init to complete (max 30s)
            val startTime = System.currentTimeMillis()
            while (_status.value == EngineStatus.INITIALIZING) {
                if (System.currentTimeMillis() - startTime > 30_000) break
                Thread.sleep(100)
            }
        }

        check(_status.value == EngineStatus.READY) {
            "VirtualEngine not initialized (status=${_status.value}). " +
            "Call initialize() first or wait for async init to complete."
        }
    }

    private fun createVirtualDirectories() {
        virtualRoot = File(context.filesDir, VirtualConstants.VIRTUAL_DIR)
        apksDir = File(virtualRoot, VirtualConstants.VIRTUAL_APKS_DIR)
        dataDir = File(virtualRoot, VirtualConstants.VIRTUAL_DATA_DIR)

        virtualRoot.mkdirs()
        apksDir.mkdirs()
        dataDir.mkdirs()

        File(virtualRoot, VirtualConstants.VIRTUAL_SNAPSHOTS_DIR).mkdirs()

        Timber.tag(TAG).d("Virtual directories created at: ${virtualRoot.absolutePath}")
    }

    private fun copyApkToVirtualStorage(
        apkPath: String,
        instanceId: String,
        packageName: String
    ): String {
        val sourceFile = File(apkPath)
        val destFile = File(apksDir, "${instanceId}.apk")
        sourceFile.copyTo(destFile, overwrite = true)

        // Android 8.0+ (API 26+) rejects loading APKs/DEX files that are writable.
        // DexFile.openDexFileNative throws SecurityException: "Writable dex file is not allowed."
        // Strip all write permissions so the file is read-only (owner r--, group r--, other r--).
        destFile.setWritable(false, false)   // remove write for everyone
        destFile.setReadable(true, false)    // ensure readable by all
        destFile.setExecutable(false, false) // APKs don't need execute bit

        createApkGuardLink(destFile)

        Timber.tag(TAG).d("APK copied to: ${destFile.absolutePath}")
        return destFile.absolutePath
    }

    /**
     * v81 (launch104 fix): some guest SDKs delete the app's own APK
     * copy during init — ZWRisk.setup() unlinks the path it reads
     * from ApplicationInfo.sourceDir while running inside the agree
     * flow. On a real device that unlink targets /data/app and fails
     * on permissions; here the copy sits in same-uid storage, so it
     * succeeds and the next activity launch dies with Resources
     * NPE ("Failed to open APK"). Keep a hard link to every copied
     * APK in .apk_guard/, a directory name the guest never sees:
     * unlinking the visible name leaves the inode alive, and the
     * in-process watchdog (ActivityThreadHook) re-links the name
     * back within milliseconds. A hard link costs no extra space.
     */
    internal fun createApkGuardLink(apkFile: File) {
        try {
            val guardDir = File(virtualRoot, ".apk_guard")
            if (!guardDir.exists()) guardDir.mkdirs()
            val guardFile = File(guardDir, apkFile.name)
            if (guardFile.exists()) guardFile.delete()
            android.system.Os.link(
                apkFile.absolutePath, guardFile.absolutePath
            )
            Timber.tag(TAG).d("APK guard link: ${guardFile.absolutePath}")
        } catch (t: Throwable) {
            Timber.tag(TAG).w(
                "APK guard link failed for ${apkFile.name}: ${t.message}"
            )
        }
    }

    /**
     * Discover split APKs for an installed host app.
     *
     * Split APKs (e.g., split_config.arm64_v8a.apk) contain native libraries
     * that are essential for apps like Unity games. Without these, the app
     * crashes with UnsatisfiedLinkError (e.g., "libmain.so not found").
     *
     * Discovery methods:
     * 1. Check the parent directory of the base APK for split_*.apk files
     * 2. Query the host PackageManager for ApplicationInfo.splitSourceDirs
     */
    private fun discoverSplitApks(baseApkPath: String, packageName: String): List<String> {
        val splits = mutableListOf<String>()

        // Method 1: Check parent directory for split_*.apk files
        // When installing from /data/app/.../base.apk, splits are siblings
        val parentDir = File(baseApkPath).parentFile
        if (parentDir != null && parentDir.isDirectory) {
            try {
                parentDir.listFiles()?.filter {
                    it.name.startsWith("split_") && it.name.endsWith(".apk") && it.isFile
                }?.forEach { splits.add(it.absolutePath) }
            } catch (e: Exception) {
                Timber.tag(TAG).d("Could not scan parent dir for splits: ${e.message}")
            }
        }

        // Method 2: Get from host PackageManager's ApplicationInfo.splitSourceDirs
        // On Android 11+, listFiles() often fails due to directory access restrictions,
        // but PM-reported paths are still directly readable via open().
        if (splits.isEmpty()) {
            try {
                @Suppress("DEPRECATION")
                val appInfo = context.packageManager.getApplicationInfo(packageName, 0)
                appInfo.splitSourceDirs?.forEach { splitPath ->
                    // Don't use File.exists() — on Android 11+ stat() may fail due to
                    // SELinux even though the file is readable. Trust PM-reported paths.
                    if (splitPath !in splits) {
                        splits.add(splitPath)
                    }
                }
            } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
                // Package not installed on host — no splits to discover
            } catch (e: Exception) {
                Timber.tag(TAG).d("Could not get split paths from PM: ${e.message}")
            }
        }

        // Method 3: Construct known ABI split paths from base APK directory
        // Play Store app bundles use predictable naming: split_config.{abi}.apk
        if (splits.isEmpty() && parentDir != null) {
            val knownAbis = listOf("arm64_v8a", "armeabi_v7a", "x86_64", "x86")
            for (abi in knownAbis) {
                val splitFile = File(parentDir, "split_config.$abi.apk")
                try {
                    java.util.zip.ZipFile(splitFile).use { /* accessible */ }
                    splits.add(splitFile.absolutePath)
                    Timber.tag(TAG).d("Found ABI split via probe: ${splitFile.name}")
                } catch (_: Exception) { /* not accessible, skip */ }
            }
        }

        if (splits.isNotEmpty()) {
            Timber.tag(TAG).i("Found ${splits.size} split APKs: ${splits.map { File(it).name }}")
        } else {
            Timber.tag(TAG).w("No split APKs found for $packageName (base=$baseApkPath)")
        }

        return splits
    }

    private fun updateAppState(instanceId: String, transform: (VirtualApp) -> VirtualApp) {
        val current = _installedApps.value.toMutableList()
        val index = current.indexOfFirst { it.instanceId == instanceId }
        if (index >= 0) {
            current[index] = transform(current[index])
            _installedApps.value = current
        }
    }

    private fun saveVirtualApp(app: VirtualApp) {
        val file = File(virtualRoot, "apps/${app.instanceId}.json")
        file.parentFile?.mkdirs()
        val gson = com.google.gson.Gson()
        val data = VirtualAppData.fromVirtualApp(app)
        file.writeText(gson.toJson(data))
    }

    private fun deleteSavedApp(instanceId: String) {
        File(virtualRoot, "apps/${instanceId}.json").delete()
    }

    private fun loadInstalledApps() {
        val appsDir = File(virtualRoot, "apps")
        if (!appsDir.exists()) return

        val apps = mutableListOf<VirtualApp>()
        appsDir.listFiles()?.filter { it.extension == "json" }?.forEach { file ->
            try {
                val json = file.readText()
                val app = parseAppJson(json)
                if (app != null && File(app.apkPath).exists()) {
                    // Reload icon from APK since Drawable is not serialized
                    var appWithIcon = reloadIconFromApk(app)

                    // Re-extract native libs if missing (fixes previously broken installs)
                    val dataRoot = File(virtualRoot, "data")
                    val reResult = NativeLibManager.reExtractIfMissing(
                        apkPath = appWithIcon.apkPath,
                        splitApkPaths = appWithIcon.splitApkPaths,
                        instanceId = appWithIcon.instanceId,
                        dataRoot = dataRoot
                    )
                    if (reResult != null) {
                        appWithIcon = appWithIcon.copy(
                            libDir = reResult.libDir,
                            librarySearchPath = reResult.librarySearchPath,
                            primaryAbi = reResult.selectedAbi
                        )
                        saveVirtualApp(appWithIcon)
                    }

                    apps.add(appWithIcon)
                    // 诊断（只采集，不改逻辑）：`allocateSlot` 返回"实际分配的槽"，
                    // 而 `VirtualApp.processSlot` 是安装时写进 JSON 的旧值。两者不一致时，
                    // 后续 `LaunchInput.slot` / `stubCandidates` 都会指向错误的 stub 池。
                    // 见 docs/计划/计划-第二阶段-槽位缺陷与代理拆分.md §七
                    val allocated = processManager.allocateSlot(appWithIcon.instanceId)
                    if (allocated != appWithIcon.processSlot) {
                        val msg = "slot-mismatch instance=${appWithIcon.instanceId} " +
                            "jsonSlot=${appWithIcon.processSlot} allocated=$allocated"
                        DiagnosticsHolder.error("slot", msg)
                        DebugTrace.fail("slot", msg)
                    } else {
                        DiagnosticsHolder.stage(
                            "slot",
                            "slot-ok instance=${appWithIcon.instanceId} slot=$allocated",
                        )
                    }

                    // Re-register in VPMS on load (lightweight, from disk)
                    serviceManager.packageManager.registerPackageFromDisk(appWithIcon)

                    // Re-initialize permissions and auto-grant all on reload
                    serviceManager.permissionManager.initializePermissions(
                        packageName = appWithIcon.packageName,
                        requestedPermissions = appWithIcon.requestedPermissions,
                        overrides = appWithIcon.permissionOverrides
                    )
                    serviceManager.permissionManager.grantAllPermissions(appWithIcon.packageName)

                    // Re-register with Binder proxies
                    if (::binderProxyManager.isInitialized) {
                        binderProxyManager.registerVirtualApp(appWithIcon)
                    }
                }
            } catch (e: Exception) {
                Timber.tag(TAG).e(e, "Failed to load app from: ${file.name}")
            }
        }

        _installedApps.value = apps
        Timber.tag(TAG).d("Loaded ${apps.size} installed apps")
    }

    // NOTE: GMS auto-install has been removed. NEXTVM now uses a Hybrid GMS Bridge
    // that proxies guest app GMS calls to the host device's real Google Play Services
    // without copying GMS APKs into the virtual environment.
    // See: core/services/gms/GmsBinderBridge.kt

    private fun parseAppJson(json: String): VirtualApp? {
        return try {
            val gson = com.google.gson.Gson()
            gson.fromJson(json, VirtualAppData::class.java)?.toVirtualApp()
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "JSON parse error")
            null
        }
    }

    /**
     * Reload the app icon from the APK file on disk.
     * Icons are Drawable (not serializable), so they are lost after JSON round-trip.
     * This uses PackageManager.getPackageArchiveInfo() which is fast and reliable.
     */
    /**
     * 取 guest 图标。**优先读 PNG 缓存**（`<virtualRoot>/apps/<instanceId>.icon.png`），
     * 没有再解析 APK 并落盘。
     *
     * 为什么需要缓存：`VirtualApp.icon` 是 `Drawable`，Gson 序列化不了 ⇒ 每次启动都
     * 重新 `getPackageArchiveInfo`（10–50 ms）+ `getApplicationIcon`（5–30 ms）。
     * 落 PNG 后后续启动只需 `BitmapFactory.decodeFile`（1–5 ms）。
     * 设计见 `docs/架构/架构-就绪依赖与早期窗口.md` §2.5.4 方案 A。
     */
    private fun reloadIconFromApk(app: VirtualApp): VirtualApp {
        if (app.icon != null) return app
        val iconFile = iconCacheFile(app.instanceId)

        // ① 命中 PNG 缓存：只解码，不碰 APK
        if (iconFile.exists()) {
            val decoded = runCatching {
                android.graphics.BitmapFactory.decodeFile(iconFile.absolutePath)
            }.getOrNull()
            if (decoded != null) {
                return app.copy(
                    icon = android.graphics.drawable.BitmapDrawable(context.resources, decoded)
                )
            }
            // 缓存损坏：删掉，走下面的重建
            runCatching { iconFile.delete() }
        }

        // ② 未命中：解析 APK → 取图标 → 落 PNG
        return try {
            val pm = context.packageManager
            val info = pm.getPackageArchiveInfo(app.apkPath, 0)
            if (info?.applicationInfo != null) {
                info.applicationInfo!!.sourceDir = app.apkPath
                info.applicationInfo!!.publicSourceDir = app.apkPath
                val icon = pm.getApplicationIcon(info.applicationInfo!!)
                runCatching { writeIconCache(icon, iconFile) }
                app.copy(icon = icon)
            } else {
                app
            }
        } catch (e: Exception) {
            Timber.tag(TAG).d("Failed to reload icon for ${app.packageName}: ${e.message}")
            app
        }
    }

    private fun iconCacheFile(instanceId: String): File =
        File(File(virtualRoot, VirtualConstants.VIRTUAL_APKS_DIR), "$instanceId.icon.png")

    /** 把任意 Drawable 画进 Bitmap 再存 PNG（`AdaptiveIconDrawable` 不是 `BitmapDrawable`）。 */
    private fun writeIconCache(icon: android.graphics.drawable.Drawable, dest: File) {
        val size = 192
        val bmp = (icon as? android.graphics.drawable.BitmapDrawable)?.bitmap
            ?: android.graphics.Bitmap.createBitmap(
                size, size, android.graphics.Bitmap.Config.ARGB_8888
            ).also { b ->
                val c = android.graphics.Canvas(b)
                icon.setBounds(0, 0, size, size)
                icon.draw(c)
            }
        dest.parentFile?.mkdirs()
        java.io.FileOutputStream(dest).use { out ->
            bmp.compress(android.graphics.Bitmap.CompressFormat.PNG, 90, out)
        }
    }

    // ==================== ActivityThreadHook Helper Methods ====================

    /**
     * Ensure the guest app's Application class has been created and initialized.
     * This MUST run before any Activity is launched for the guest app.
     *
     * The boot sequence mirrors real Android:
     * 1. Create ClassLoader (already done by getOrCreateClassLoader)
     * 2. Create VirtualContext for the Application
     * 3. Instantiate the Application subclass via ClassLoader
     * 4. Install ContentProviders (BEFORE onCreate!)
     * 5. Call Application.attachBaseContext()
     * 6. Call Application.onCreate()
     */
    /**
     * Rewrite ActivityThread's bind-data process name to the guest's.
     * The stub process was bound by AMS under com.nextvm.app:pN, and
     * ActivityThread.currentProcessName() reads exactly this field —
     * the last place the stub identity remains visible to guest code
     * after the kernel-comm and argv0 renames.
     */
    private fun rewriteBoundProcessName(guestProcessName: String) {
        val atClass = Class.forName("android.app.ActivityThread")
        val activityThread = atClass.getMethod("currentActivityThread").invoke(null) ?: return
        val boundField = atClass.getDeclaredField("mBoundApplication")
        boundField.isAccessible = true
        val bound = boundField.get(activityThread) ?: return
        val nameField = bound.javaClass.getDeclaredField("processName")
        nameField.isAccessible = true
        nameField.set(bound, guestProcessName)
        val readBack = atClass.getMethod("currentProcessName").invoke(null) as? String
        Timber.tag(TAG).i("AppBindData.processName rewritten to $guestProcessName (readback: $readBack)")
    }

    fun ensureGuestApplicationBooted(instanceId: String, packageName: String, apkPath: String) {
        // Skip if already booted
        if (applicationManager.getApplication(instanceId) != null) {
            Timber.tag(TAG).d("Guest Application already booted for $instanceId")
            return
        }

        Timber.tag(TAG).i("Booting guest Application for $instanceId ($packageName)")

        try {
            // Get the app metadata
            val app = findApp(instanceId) ?: run {
                Timber.tag(TAG).w("App not found for $instanceId, skipping Application boot")
                return
            }

            // Get or create ClassLoader
            val classLoader = getOrCreateClassLoader(instanceId, apkPath)

            // Create a VirtualContext for the Application
            val virtualContext = com.nextvm.core.sandbox.VirtualContext(
                base = context,
                instanceId = instanceId,
                guestPackageName = packageName,
                sandboxManager = sandboxManager
            )
            virtualContext.setGuestClassLoader(classLoader)

            // Set binder interceptor for GMS binder proxying on bindService()
            setupBinderInterceptor(virtualContext, instanceId, packageName)

            // CRITICAL: Create and inject guest Resources BEFORE Application boot.
            // Without this, guest code calling context.getString(R.string.foo) or
            // ContentProvider.onCreate() -> context.getString() will look up resource IDs
            // in the HOST's resource table, causing Resources$NotFoundException for IDs
            // like 0x7f120025 that only exist in the guest APK.
            try {
                val guestResources = resourceManager.createResourcesForApp(
                    context = context,
                    apkPath = apkPath,
                    splitApkPaths = app.splitApkPaths.ifEmpty { null },
                    libDir = getNativeLibDir(instanceId),
                    classLoader = classLoader,
                    instanceId = instanceId
                )
                if (guestResources != null) {
                    virtualContext.setGuestResources(guestResources)
                    Timber.tag(TAG).d("Guest Resources injected for $instanceId")
                } else {
                    Timber.tag(TAG).w("Failed to create guest Resources for $instanceId — resource lookups may fail")
                }
            } catch (e: Exception) {
                Timber.tag(TAG).e(e, "Error creating guest Resources for $instanceId")
            }

            // Get Application class name from parsed APK metadata
            val applicationClassName = app.applicationClassName

            // Get ContentProvider info for auto-init
            val providerNames = app.providers
            val providerAuthorities = mutableMapOf<String, String>()
            // Build authority map from VPMS
            for (providerName in providerNames) {
                val authority = serviceManager.packageManager
                    .getProviderAuthority(packageName, providerName)
                if (authority != null) {
                    providerAuthorities[providerName] = authority
                }
            }

            // v39: also recover each provider's manifest meta-data. The
            // records VPMS keeps for disk-loaded apps carry bare
            // ProviderInfo objects (name only), so parse the APK itself —
            // the same getPackageArchiveInfo route ApkParser uses at
            // install time. Providers reading their meta-data during
            // attachInfo/onCreate need it present on the ProviderInfo.
            val providerMetaData = mutableMapOf<String, Bundle>()
            try {
                val archiveInfo = context.packageManager.getPackageArchiveInfo(
                    apkPath,
                    PackageManager.GET_PROVIDERS or PackageManager.GET_META_DATA
                )
                archiveInfo?.providers?.forEachIndexed { idx, parsed ->
                    parsed.metaData?.let { providerMetaData[parsed.name] = it }
                    if (providerAuthorities[parsed.name] == null &&
                        !parsed.authority.isNullOrEmpty()
                    ) {
                        providerAuthorities[parsed.name] = parsed.authority
                    }
                    // v118 probe (read-only): system ProviderInfo
                    // fields per provider, in system-parser order, so
                    // the install order in breadcrumb can be compared
                    // against it — and so initOrder / permissions /
                    // multiprocess / processName are on record instead
                    // of assumed. Logged to breadcrumb (buffered
                    // before attachFile) and to Timber, since this
                    // block may run before the breadcrumb file is
                    // attached in some paths.
                    val fields = "v118-provider-fields idx=$idx " +
                        "name=${parsed.name} authority=${parsed.authority} " +
                        "initOrder=${parsed.initOrder} " +
                        "exported=${parsed.exported} enabled=${parsed.enabled} " +
                        "multiprocess=${parsed.multiprocess} " +
                        "readPermission=${parsed.readPermission} " +
                        "writePermission=${parsed.writePermission} " +
                        "process=${parsed.processName}"
                    try {
                        com.nextvm.core.virtualization.lifecycle.GuestBreadcrumb.log(fields)
                    } catch (_: Throwable) {
                    }
                    Timber.tag(TAG).i("%s", fields)
                }
            } catch (e: Exception) {
                Timber.tag(TAG).w(e, "Provider meta-data parse failed for $packageName")
            }

            // Arm native /proc/self spoofing (cmdline/maps/comm) for this
            // guest BEFORE its Application runs. Packer shells read /proc
            // inside attachBaseContext — i.e. during bindApplication below —
            // and nativeSpoofProcSelf was previously never called at all,
            // which left the native spoof state (package name) empty and
            // every /proc spoof check inert.
            try {
                nativeHookBridge.spoofProcSelf(android.os.Process.myPid(), packageName)
            } catch (e: Exception) {
                Timber.tag(TAG).w(e, "spoofProcSelf failed for $packageName")
            }

            // Arm the seccomp raw-syscall diagnostic: anything in this
            // process that issues path syscalls via direct svc (past
            // every libc hook) gets attributed and logged.
            try {
                val diagLog = File(context.filesDir, "seccomp-diag.log")
                nativeHookBridge.armSeccompDiag(diagLog.absolutePath)
            } catch (e: Exception) {
                Timber.tag(TAG).w(e, "armSeccompDiag failed for $packageName")
            }

            // Capture the stub slot BEFORE any renaming below:
            // VirtualCallerResolver parses the slot out of the process
            // name to route PM calls; once the name becomes the guest's,
            // the slot must come from this cache or PM isolation breaks.
            VirtualCallerResolver.cacheProcessSlotFromCurrentName()

            // Take on the guest's process identity at the source:
            // rename this stub process (kernel comm via prctl, argv0)
            // to the guest's process name BEFORE its Application runs.
            // The /proc spoofs above only fix what hooked readers see;
            // the process name is also visible on channels no read hook
            // can reach (framework process-name queries, the guest's
            // own children inspecting their parent, ps/task views).
            try {
                // Process.setArgV0 is @hide — invoke reflectively (the
                // runtime's hidden-API bypass makes it callable)
                val setArgV0 = android.os.Process::class.java
                    .getMethod("setArgV0", String::class.java)
                setArgV0.invoke(null, packageName)
            } catch (e: Exception) {
                Timber.tag(TAG).w(e, "setArgV0 failed for $packageName")
            }
            try {
                nativeHookBridge.setProcessName(packageName)
            } catch (e: Exception) {
                Timber.tag(TAG).w(e, "setProcessName failed for $packageName")
            }

            // Rewrite the framework's own record of this process's name:
            // ActivityThread.currentProcessName() (and with it
            // Application.getProcessName()) reads
            // mBoundApplication.processName, which still says
            // com.nextvm.app:pN after the kernel/argv renames above.
            // The slot was cached above, so this cannot break the PM
            // caller's slot resolution.
            try {
                rewriteBoundProcessName(packageName)
            } catch (e: Exception) {
                Timber.tag(TAG).w(e, "rewriteBoundProcessName failed for $packageName")
            }

            // v57: for the CM guest, suspend /proc/self spoofing for
            // the duration of the bind. Its SecNeo mini-linker stub
            // (libDexHelper.so) parses the real /proc/self/maps in its
            // constructor — which runs inside bindApplication below,
            // when the shell's attach triggers System.loadLibrary —
            // to resolve libc symbols and locate its own image; the
            // spoofed maps silently abort its registration chain and
            // every H.* native stays unregistered. The stub is also
            // exempt from GOT late-patching on the native side.
            val suspendSpoof =
                packageName == "com.greenpoint.android.mc10086.activity"
            if (suspendSpoof) {
                try {
                    nativeHookBridge.setProcSpoofSuspended(true)
                } catch (e: Exception) {
                    Timber.tag(TAG).w(e, "setProcSpoofSuspended(true) failed")
                }
            }
            // v137: path-fidelity redirections now live in
            // getOrCreateClassLoader (before any classloader build);
            // the v135 bind-time registration here was too late (the
            // framework classloader was already built+cached empty).
            try {
                // Boot the Application via ApplicationManager
                applicationManager.bindApplication(
                    instanceId = instanceId,
                    packageName = packageName,
                    applicationClassName = applicationClassName,
                    apkPath = apkPath,
                    classLoader = classLoader,
                    virtualContext = virtualContext,
                    providerNames = providerNames,
                    providerAuthorities = providerAuthorities,
                    providerMetaData = providerMetaData,
                    frameworkLoadedApk = if (
                        DebugFlags.isOn(DebugFlags.FRAMEWORK_BIND, true)
                    ) {
                        frameworkLoadedApks[instanceId]
                    } else {
                        // 采 legacy 路径样本用：classloader 仍由 framework 建，只让 VAM 手工装配。
                        // 不额外打点：路径事实由 bindApplication 的 `frameworkLoadedApk=` 表达，
                        // 开关取值由 DebugFlags.snapshot() 落到 debug-trace.log。
                        null
                    }
                )
            } finally {
                if (suspendSpoof) {
                    try {
                        nativeHookBridge.setProcSpoofSuspended(false)
                    } catch (e: Exception) {
                        Timber.tag(TAG).w(
                            e, "setProcSpoofSuspended(false) failed"
                        )
                    }
                }
            }

            Timber.tag(TAG).i("Guest Application booted successfully for $instanceId")
        } catch (e: UnsatisfiedLinkError) {
            // Native library failed to load — mark as booted anyway to prevent
            // infinite crash loops (the guest process keeps restarting otherwise).
            // The guest app will likely malfunction but at least the system won't loop.
            Timber.tag(TAG).e(e, "Native library load failed for $instanceId — guest app may not work correctly")
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to boot guest Application for $instanceId")
        }
    }

    /**
     * Get the native library directory for a guest app instance.
     */
    fun getNativeLibDir(instanceId: String): String? {
        val app = findApp(instanceId) ?: return null
        val libDir = File(virtualRoot, "data/${app.instanceId}/lib")
        return if (libDir.exists()) libDir.absolutePath else null
    }

    /**
     * Get the data directory for a guest app instance.
     */
    fun getDataDir(instanceId: String): String? {
        val dataPath = File(virtualRoot, "data/$instanceId")
        return if (dataPath.exists()) dataPath.absolutePath else null
    }

    /**
     * Get the VirtualResourceManager.
     */
    fun getResourceManager(): VirtualResourceManager? {
        return resourceManager
    }

    /**
     * Get the theme resource ID for a guest app's activity.
     * Returns activity-specific theme if set, falls back to application theme.
     */
    fun getThemeResId(instanceId: String): Int {
        val app = findApp(instanceId) ?: return 0
        return app.metaData["_nextvm_theme_res_id"]?.toIntOrNull() ?: 0
    }

    /**
     * Get theme resource ID from parsed manifest via PackageManagerProxy.
     * Returns activity-specific theme, falls back to application theme.
     */
    fun getActivityThemeResId(packageName: String, activityName: String): Int {
        if (!::binderProxyManager.isInitialized) return 0
        return binderProxyManager.getActivityTheme(packageName, activityName)
    }

    /**
     * Get the guest Application instance for a virtual app.
     */
    fun getGuestApplication(instanceId: String): android.app.Application? {
        return applicationManager.getApplication(instanceId)
    }

    /**
     * Wrap an Activity's base context with VirtualContext for file isolation.
     *
     * CRITICAL: We must wrap the Activity's CURRENT base context (not the Activity itself)
     * to avoid circular ContextWrapper delegation that causes StackOverflowError
     * in getDisplay()/getDisplayNoVerify() calls.
     */
    fun wrapActivityContext(
        activity: android.app.Activity,
        instanceId: String,
        packageName: String
    ) {
        try {
            // Get the Activity's current base context (the real ContextImpl)
            val mBaseField = android.content.ContextWrapper::class.java.getDeclaredField("mBase")
            mBaseField.isAccessible = true
            val currentBase = mBaseField.get(activity) as? android.content.Context
                ?: run {
                    Timber.tag(TAG).w("Activity base context is null for $instanceId")
                    com.nextvm.core.virtualization.lifecycle.GuestBreadcrumb
                        .log("wrapActivityContext SKIP base-null $instanceId")
                    return
                }

            // Don't double-wrap
            if (currentBase is com.nextvm.core.sandbox.VirtualContext) {
                Timber.tag(TAG).d("Activity already wrapped for $instanceId")
                com.nextvm.core.virtualization.lifecycle.GuestBreadcrumb
                    .log("wrapActivityContext SKIP already-wrapped $instanceId")
                return
            }

            val virtualContext = com.nextvm.core.sandbox.VirtualContext(
                base = currentBase,  // wrap the base, NOT the activity
                instanceId = instanceId,
                guestPackageName = packageName,
                sandboxManager = sandboxManager
            )

            // Set binder interceptor for GMS binder proxying on bindService()
            setupBinderInterceptor(virtualContext, instanceId, packageName)

            // Set guest ClassLoader on the virtual context
            val guestCl = getClassLoader(instanceId)
            if (guestCl != null) {
                virtualContext.setGuestClassLoader(guestCl)
            }

            // CRITICAL: Set guest Application so getApplicationContext() returns the
            // guest Application, NOT the host NextVmApplication. Without this:
            // 1. Hilt/Dagger apps crash: they cast getApplicationContext() to their
            //    Application subclass which implements GeneratedComponentManager
            // 2. GMS "Unknown calling package" errors: GMS SDK calls
            //    getApplicationContext().bindService() which bypasses VirtualContext's
            //    bindService() override → binder not wrapped → package not rewritten
            val guestApp = getGuestApplication(instanceId)
            if (guestApp != null) {
                virtualContext.setGuestApplication(guestApp)
            }

            // Replace the Activity's base context
            mBaseField.set(activity, virtualContext)
            Timber.tag(TAG).d("VirtualContext wrapped for activity $instanceId")
            // 这四个出口都要留 breadcrumb：调用方用 runSafe 包着，异常会被吞，
            // 而 guest 进程的 Timber 在部分 ROM 上不可见 → 只能靠 breadcrumb 判读。
            // 同时打出传进去的 packageName：若它本身是宿主，guestPackageName 就会错。
            com.nextvm.core.virtualization.lifecycle.GuestBreadcrumb
                .log("wrapActivityContext OK $instanceId pkg=$packageName base=${currentBase.javaClass.name} " +
                    "activityId=${System.identityHashCode(activity)} vctxId=${System.identityHashCode(virtualContext)}")
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to wrap activity context for $instanceId")
            com.nextvm.core.virtualization.lifecycle.GuestBreadcrumb
                .logThrowable("wrapActivityContext FAILED $instanceId", e)
        }
    }

    /**
     * Internal data class for JSON serialization.
     * Includes all Android 16 framework fields.
     */
    private data class VirtualAppData(
        val packageName: String = "",
        val appName: String = "",
        val versionName: String = "",
        val versionCode: Long = 0,
        val apkPath: String = "",
        val instanceId: String = "",
        val processSlot: Int = -1,
        val installedAt: Long = 0,
        val is64Bit: Boolean = true,
        val mainActivity: String? = null,
        val activities: List<String> = emptyList(),
        val services: List<String> = emptyList(),
        val providers: List<String> = emptyList(),
        val receivers: List<String> = emptyList(),
        // Android 16 framework fields
        val minSdkVersion: Int = 1,
        val targetSdkVersion: Int = 35,
        val isMultiArch: Boolean = false,
        val use32bitAbi: Boolean = false,
        val extractNativeLibs: Boolean = true,
        val useEmbeddedDex: Boolean = false,
        val isDebuggable: Boolean = false,
        val installLocation: Int = 0,
        val pageSizeCompat: Int = 0,
        val splitApkPaths: List<String> = emptyList(),
        val splitNames: List<String> = emptyList(),
        val hasSplitApks: Boolean = false,
        val isolatedSplits: Boolean = false,
        val applicationClassName: String? = null,
        val requestedPermissions: List<String> = emptyList(),
        val nativeAbis: List<String> = emptyList(),
        val metaData: Map<String, String> = emptyMap(),
        val activityAliases: Map<String, String> = emptyMap(),
        val dataDir: String = "",
        val libDir: String = "",
        val librarySearchPath: String = "",
        val primaryAbi: String = "",
        val cacheDir: String = ""
    ) {
        fun toVirtualApp() = VirtualApp(
            packageName = packageName,
            appName = appName,
            versionName = versionName,
            versionCode = versionCode,
            apkPath = apkPath,
            instanceId = instanceId,
            processSlot = processSlot,
            installedAt = installedAt,
            is64Bit = is64Bit,
            mainActivity = mainActivity,
            activities = activities,
            services = services,
            providers = providers,
            receivers = receivers,
            minSdkVersion = minSdkVersion,
            targetSdkVersion = targetSdkVersion,
            isMultiArch = isMultiArch,
            use32bitAbi = use32bitAbi,
            extractNativeLibs = extractNativeLibs,
            useEmbeddedDex = useEmbeddedDex,
            isDebuggable = isDebuggable,
            installLocation = installLocation,
            pageSizeCompat = pageSizeCompat,
            splitApkPaths = splitApkPaths,
            splitNames = splitNames,
            hasSplitApks = hasSplitApks,
            isolatedSplits = isolatedSplits,
            applicationClassName = applicationClassName,
            requestedPermissions = requestedPermissions,
            nativeAbis = nativeAbis,
            metaData = metaData,
            activityAliases = activityAliases,
            dataDir = dataDir,
            libDir = libDir,
            librarySearchPath = librarySearchPath,
            primaryAbi = primaryAbi,
            cacheDir = cacheDir
        )

        companion object {
            fun fromVirtualApp(app: VirtualApp) = VirtualAppData(
                packageName = app.packageName,
                appName = app.appName,
                versionName = app.versionName,
                versionCode = app.versionCode,
                apkPath = app.apkPath,
                instanceId = app.instanceId,
                processSlot = app.processSlot,
                installedAt = app.installedAt,
                is64Bit = app.is64Bit,
                mainActivity = app.mainActivity,
                activities = app.activities,
                services = app.services,
                providers = app.providers,
                receivers = app.receivers,
                minSdkVersion = app.minSdkVersion,
                targetSdkVersion = app.targetSdkVersion,
                isMultiArch = app.isMultiArch,
                use32bitAbi = app.use32bitAbi,
                extractNativeLibs = app.extractNativeLibs,
                useEmbeddedDex = app.useEmbeddedDex,
                isDebuggable = app.isDebuggable,
                installLocation = app.installLocation,
                pageSizeCompat = app.pageSizeCompat,
                splitApkPaths = app.splitApkPaths,
                splitNames = app.splitNames,
                hasSplitApks = app.hasSplitApks,
                isolatedSplits = app.isolatedSplits,
                applicationClassName = app.applicationClassName,
                requestedPermissions = app.requestedPermissions,
                nativeAbis = app.nativeAbis,
                metaData = app.metaData,
                activityAliases = app.activityAliases,
                dataDir = app.dataDir,
                libDir = app.libDir,
                librarySearchPath = app.librarySearchPath,
                primaryAbi = app.primaryAbi,
                cacheDir = app.cacheDir
            )
        }
    }
}
