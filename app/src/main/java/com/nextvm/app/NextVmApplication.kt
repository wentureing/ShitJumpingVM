package com.nextvm.app

import android.app.Application
import com.nextvm.core.model.VmResult
import com.nextvm.core.virtualization.engine.VirtualEngine
import dagger.hilt.android.HiltAndroidApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import timber.log.Timber
import javax.inject.Inject

@HiltAndroidApp
class NextVmApplication : Application() {

    @Inject
    lateinit var engine: VirtualEngine

    // Application-level coroutine scope
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    override fun onCreate() {
        super.onCreate()
        // 路径欺骗配置只在启动时读一次（改配置需重启生效）
        runCatching { com.nextvm.core.model.PathSpoofConfig.load(filesDir) }
        // 系统服务代理策略（通知/无障碍/壁纸/DP/媒体 的 forward|block），同样只在启动时读一次
        runCatching { com.nextvm.core.model.NotifPolicy.load(filesDir) }


        // ===== 标准行为记录：Android 官方生命周期回调旁听启动编排顺序 =====
        com.nextvm.core.virtualization.engine.LifecycleRecorder.install(this)

        // 1. Initialize logging
        if (BuildConfig.DEBUG) {
            Timber.plant(Timber.DebugTree())
        }
        Timber.i("NEXTVM Application started — Android ${android.os.Build.VERSION.SDK_INT}")

        // 2. CRITICAL: Install ATHook SYNCHRONOUSLY on main thread FIRST!
        //    This MUST happen BEFORE any EXECUTE_TRANSACTION arrives from ActivityThread.
        //    In child processes (:p0, :p1), Android sends EXECUTE_TRANSACTION immediately
        //    after Application.onCreate() returns, so ATHook must be ready by then.
        engine.installActivityThreadHookEarly(this)

        // 2.5 (v44): Wrap the raw "activity" binder in ServiceManager's
        //     cache SYNCHRONOUSLY. launch61 proved guest code reaches
        //     AMS through this raw binder (never through the replaced
        //     singleton), so the wrap must be in place before any
        //     guest code can capture the binder from the cache.
        try {
            engine.installActivityBinderWrapEarly(this)
        } catch (t: Throwable) {
            Timber.e(t, "ActivityBinderWrap install failed")
        }

        // 2.9 首趟 native patch 必须同步：否则 hook 安装时刻不确定，
        //     运行期早加载的库会一直不被 patch（实测出现过 4.3s 窗口）。
        //     只同步这一步（两次 dl_iterate_phdr，几百 µs），其余重步骤仍在后台。
        engine.initNativeHooksEarly(this)

        // 3. 方案 B：早期阶段（诊断 + 所有系统服务代理）**同步**跑完，
        //    保证 Application.onCreate 之后立刻可用的能力（通知 / ContentResolver / AMS / PMS）就绪。
        //    实测 Step 1-15 约 72 ms（详见 docs/架构/架构-就绪依赖与早期窗口.md §2.2）。
        try {
            when (val r = engine.initialize(stopAfterEarly = true)) {
                is VmResult.Success -> Timber.i("VirtualEngine EARLY phase ready")
                is VmResult.Error -> Timber.e(r.exception, "VirtualEngine early phase failed: ${r.message}")
                is VmResult.Loading -> { /* no-op */ }
            }
        } catch (t: Throwable) {
            Timber.e(t, "VirtualEngine early phase threw")
        }

        // 4. 第二阶段（Step 16：loadInstalledApps，实测 25 ms；首次启动 100–400 ms 因要生成 icon PNG）
        //    留在后台，不阻塞 Application.onCreate。
        appScope.launch {
            runCatching { engine.initializeRest() }
                .onSuccess { Timber.i("VirtualEngine fully initialized ✓") }
                .onFailure { Timber.e(it, "VirtualEngine rest phase failed") }
        }
    }
}
