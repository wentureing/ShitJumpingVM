package com.nextvm.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.util.Base64
import android.util.Log
import com.nextvm.core.model.VmResult
import com.nextvm.core.model.identity.DeviceIdentity
import com.nextvm.core.model.identity.DeviceIdentityDeriver
import com.nextvm.core.model.identity.IdentityFile
import com.nextvm.core.model.identity.IdentitySources
import com.nextvm.core.binder.proxy.identity.GlobalPermissionConfigStore
import com.nextvm.core.binder.proxy.identity.GuestPermissionConfigStore
import com.nextvm.core.binder.proxy.identity.UsedPermissionTracker
import com.nextvm.core.model.identity.GuestPermissionConfig
import com.nextvm.core.model.identity.PermissionPolicyConfig
import com.nextvm.core.common.diagnostics.DiagnosticsHolder
import com.nextvm.core.sandbox.SandboxManager
import com.nextvm.core.virtualization.VirtualEngine
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.EntryPointAccessors
import dagger.hilt.components.SingletonComponent

/**
 * 命令行入口（sandboxsensor 补丁，v2）。
 *
 * 目的：让容器可以被 adb / 脚本驱动，不需要点 UI。
 *
 * 命令一览：
 *
 *   # 安装（path 必须是容器可读的路径；/sdcard 会被容器自身重定向，
 *   #       建议先 push 到 /data/local/tmp 再复制进 app 私有目录）
 *   adb shell am broadcast -n com.nextvm.app/.CmdReceiver \
 *       -a com.nextvm.cmd.INSTALL --es path /data/user/0/com.nextvm.app/files/inbox/x.apk
 *
 *   # 启动 LAUNCHER Activity
 *   adb shell am broadcast -n com.nextvm.app/.CmdReceiver \
 *       -a com.nextvm.cmd.LAUNCH --es pkg com.example.app
 *
 *   # 启动指定 Activity（新增：解决「容器只认 LAUNCHER」的限制）
 *   adb shell am broadcast -n com.nextvm.app/.CmdReceiver \
 *       -a com.nextvm.cmd.LAUNCH_ACTIVITY \
 *       --es pkg com.example.app --es activity com.example.app.SomeActivity
 *
 *   # 卸载
 *   adb shell am broadcast -n com.nextvm.app/.CmdReceiver \
 *       -a com.nextvm.cmd.UNINSTALL --es pkg com.example.app
 *
 *   # 路径欺骗豁免：这些包不做任何路径形态欺骗（不产生合成路径），但仍隔离到沙箱
 *   # 改完需重启容器/guest 生效
 *   adb shell am broadcast -n com.nextvm.app/.CmdReceiver \
 *       -a com.nextvm.cmd.SPOOF_EXEMPT_ADD --es pkg mark.via
 *   adb shell am broadcast -n com.nextvm.app/.CmdReceiver \
 *       -a com.nextvm.cmd.SPOOF_EXEMPT_REMOVE --es pkg mark.via
 *   adb shell am broadcast -n com.nextvm.app/.CmdReceiver -a com.nextvm.cmd.SPOOF_EXEMPT_LIST
 *
 *   # 列出已安装的 guest（结果打到 logcat -s CmdReceiver）
 *   adb shell am broadcast -n com.nextvm.app/.CmdReceiver -a com.nextvm.cmd.LIST
 *
 * 结果统一写 logcat，tag=CmdReceiver：
 *   adb logcat -d -s CmdReceiver
 *
 * 注意：exported receiver 无权限保护，仅用于实验环境；正式化需加自定义 permission
 * 或校验 callingUid。
 */
class CmdReceiver : BroadcastReceiver() {

    @EntryPoint
    @InstallIn(SingletonComponent::class)
    interface CmdEntryPoint {
        fun engine(): VirtualEngine
        fun sandbox(): SandboxManager
    }

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        val engine = try {
            EntryPointAccessors.fromApplication(
                context.applicationContext,
                CmdEntryPoint::class.java
            ).engine()
        } catch (t: Throwable) {
            Log.e(TAG, "engine unavailable: ${t.message}", t)
            return
        }
        // 探针输出导出用的沙箱管理器（与 engine 分开取，任一方缺失不影响另一方）
        val sandbox = try {
            EntryPointAccessors.fromApplication(
                context.applicationContext,
                CmdEntryPoint::class.java
            ).sandbox()
        } catch (t: Throwable) {
            Log.e(TAG, "sandbox unavailable: ${t.message}", t)
            null
        }

        when (action) {
            ACTION_INSTALL -> {
                val path = intent.getStringExtra("path")
                if (path.isNullOrBlank()) {
                    Log.w(TAG, "INSTALL: missing --es path")
                    return
                }
                val r = engine.installApp(path)
                Log.i(TAG, "INSTALL $path -> $r")
            }

            ACTION_LAUNCH -> {
                val pkg = intent.getStringExtra("pkg")
                if (pkg.isNullOrBlank()) {
                    Log.w(TAG, "LAUNCH: missing --es pkg")
                    return
                }
                val r = engine.launchAppByPackage(pkg)
                if (r is VmResult.Error) Log.e(TAG, "LAUNCH $pkg -> $r")
                else Log.i(TAG, "LAUNCH $pkg -> $r")
            }

            ACTION_LAUNCH_ACTIVITY -> {
                val pkg = intent.getStringExtra("pkg")
                val activity = intent.getStringExtra("activity")
                if (pkg.isNullOrBlank()) {
                    Log.w(TAG, "LAUNCH_ACTIVITY: missing --es pkg")
                    return
                }
                if (activity.isNullOrBlank()) {
                    Log.w(TAG, "LAUNCH_ACTIVITY: missing --es activity（可先用 LAUNCH 启动 LAUNCHER）")
                    return
                }
                val r = engine.launchAppByPackage(pkg, activity)
                if (r is VmResult.Error) Log.e(TAG, "LAUNCH_ACTIVITY $pkg/$activity -> $r")
                else Log.i(TAG, "LAUNCH_ACTIVITY $pkg/$activity -> $r")
            }

            ACTION_LAUNCH_NEW -> {
                // 等价于 Launcher 长按"新开"：forceNewSession=true ⇒ 借一个新 stub、开一个新窗口。
                // 命令行无法长按，所以必须有一条命令能造出"同一实例多个窗口/多个 stub 占用"的状态。
                val pkg = intent.getStringExtra("pkg")
                if (pkg.isNullOrBlank()) {
                    Log.w(TAG, "LAUNCH_NEW: missing --es pkg")
                    return
                }
                val app = engine.getInstalledApps().firstOrNull { it.packageName == pkg }
                if (app == null) {
                    DiagnosticsHolder.stage("slot", "launch-new skipped: $pkg not installed")
                    return
                }
                val r = engine.launchApp(app.instanceId, forceNewSession = true)
                DiagnosticsHolder.stage("slot", "launch-new pkg=$pkg instance=${app.instanceId} -> $r")
            }

            ACTION_BRING_TO_FRONT -> {
                // 切前台。--ei taskId 可指定窗口；不传则取该实例的第一个窗口。
                val instance = intent.getStringExtra("instance")
                if (instance.isNullOrBlank()) {
                    Log.w(TAG, "BRING_TO_FRONT: missing --es instance")
                    return
                }
                val taskId = intent.getIntExtra("taskId", 0)
                val front = engine.bringToFront(instance, taskId)
                DiagnosticsHolder.stage(
                    "slot",
                    "cmd-bring-to-front instance=$instance requested=$taskId front=$front",
                )
            }

            ACTION_RECONCILE -> {
                // 手动触发一次全量惰性回收，用于验证"STALE 是否被清掉"，不必等下一次 LAUNCH。
                // 只读语义不变：它做的仍然是 releaseSlots 那套（清 task → 释放租约 → 还 stub + 释放槽位）。
                val n = engine.reconcileSlots()
                DiagnosticsHolder.stage("slot", "manual-reconcile reclaimed=$n")
            }

            ACTION_UNINSTALL -> {
                val pkg = intent.getStringExtra("pkg")
                if (pkg.isNullOrBlank()) {
                    Log.w(TAG, "UNINSTALL: missing --es pkg")
                    return
                }
                val r = engine.uninstallAppByPackage(pkg)
                Log.i(TAG, "UNINSTALL $pkg -> $r")
            }

            ACTION_KILL_PROCESS_ONLY -> {
                // **测试专用**：只杀 guest 进程，不动租约/槽位/stub ⇒ 人为制造 STALE。
                // 存在的理由：正常使用中 STALE 来自"guest 自己退出/崩溃/系统回收"，都不受控；
                // 而 `run-as com.nextvm.app kill` 会因 SELinux（runas_app 域 → untrusted_app 域）
                // 报 Operation not permitted。在容器进程内 killProcess 才是同域操作，必定成功。
                val instance = intent.getStringExtra("instance")
                if (instance.isNullOrBlank()) {
                    Log.w(TAG, "KILL_PROCESS_ONLY: missing --es instance")
                    return
                }
                val st = engine.slotStatus(force = true).firstOrNull { it.instanceId == instance }
                val pid = st?.pid ?: 0
                if (pid <= 0) {
                    DiagnosticsHolder.stage(
                        "slot",
                        "kill-process-only instance=$instance skipped (no pid, state=${st?.state})",
                    )
                    return
                }
                android.os.Process.killProcess(pid)
                DiagnosticsHolder.stage(
                    "slot",
                    "kill-process-only instance=$instance pid=$pid " +
                        "(lease/stub deliberately kept ⇒ next reconcile should see STALE)",
                )
            }

            ACTION_STOP -> {
                // 真正停实例：逻辑终止 + 杀真实进程（否则下次 LAUNCH 复用旧进程、拿不到新 bind）
                val instance = intent.getStringExtra("instance")
                if (instance.isNullOrBlank()) {
                    Log.w(TAG, "STOP: missing --es instance")
                    return
                }
                val r = try {
                    engine.stopApp(instance)
                } catch (t: Throwable) {
                    "failed ${t.javaClass.simpleName}: ${t.message}"
                }
                Log.i(TAG, "STOP $instance -> $r")
            }

            ACTION_LIST -> {
                try {
                    val apps = engine.getInstalledApps()
                    Log.i(TAG, "LIST count=${apps.size}")
                    apps.forEach {
                        Log.i(
                            TAG,
                            "APP pkg=${it.packageName} instance=${it.instanceId} " +
                                    "slot=${it.processSlot} main=${it.mainActivity} apk=${it.apkPath}"
                        )
                    }
                    // 诊断：把"三个真相"并排打出来（jsonSlot / pmSlot / leaseSlot）。
                    // 只采集不改逻辑；判读用 run-as cat files/checks.log 里的 slotdbg 行。
                    engine.debugSlotSnapshot().forEach { Log.i(TAG, it) }
                } catch (t: Throwable) {
                    Log.e(TAG, "LIST failed: ${t.message}", t)
                }
            }

            ACTION_TASKS -> {
                try {
                    // 复用 slotStatus：每行带 instanceId / state / taskCount，tasks 里是
                    // TaskRef(taskId, numActivities, topComponent) —— 不再新增数据结构。
                    // 输出**双写**：Log.i 给人看（可能被 ROM 吞），DiagnosticsHolder.stage
                    // 落 checks.log 供 run-as 判读（规则 20：只打 Timber 不算可判定）。
                    val rows = engine.slotStatus(force = true)
                    Log.i(TAG, "TASKS slots=${rows.size}")
                    DiagnosticsHolder.stage("tasks", "TASKS slots=${rows.size}")
                    rows.forEach { st ->
                        val line = "SLOT slot=${st.slot} state=${st.state} " +
                            "instance=${st.instanceId ?: "-"} pkg=${st.packageName ?: "-"} " +
                            "pid=${st.pid} tasks=${st.taskCount} note=${st.note.ifBlank { "-" }}"
                        Log.i(TAG, line)
                        DiagnosticsHolder.stage("tasks", line)
                        st.tasks.forEach { t ->
                            val tl = "TASK slot=${st.slot} instance=${st.instanceId ?: "-"} " +
                                "taskId=${t.taskId} numActivities=${t.numActivities} " +
                                "top=${t.topComponent ?: "-"}"
                            Log.i(TAG, tl)
                            DiagnosticsHolder.stage("tasks", tl)
                        }
                    }
                    // 按实例聚合：一个实例占了哪些槽 / 多少 task。
                    // 多进程接入后同一个 instanceId 会出现在多个 slot，这一行就是它的主视图。
                    rows.filter { it.instanceId != null }
                        .groupBy { it.instanceId!! }
                        .forEach { (inst, list) ->
                            val il = "INSTANCE instance=$inst " +
                                "pkg=${list.firstOrNull()?.packageName ?: "-"} " +
                                "slots=${list.map { it.slot }} " +
                                "states=${list.map { it.state }} " +
                                "tasks=${list.sumOf { it.taskCount }}"
                            Log.i(TAG, il)
                            DiagnosticsHolder.stage("tasks", il)
                        }
                } catch (t: Throwable) {
                    Log.e(TAG, "TASKS failed: ${t.message}", t)
                    DiagnosticsHolder.error("tasks", "TASKS failed: ${t.message}", t)
                }
            }

            ACTION_COLLECT_OUT -> {                if (sandbox == null) {
                    Log.e(TAG, "COLLECT_OUT: sandbox unavailable")
                    return
                }
                try {
                    val collected = sandbox.collectProbeOutput()
                    collected.forEach {
                        Log.i(
                            TAG,
                            "COLLECT instance=${it.instanceId} name=${it.name} " +
                                "bytes=${it.bytes} sha=${it.sha256.take(8)}"
                        )
                    }
                    Log.i(TAG, "COLLECT_OUT done files=${collected.size}")
                } catch (t: Throwable) {
                    Log.e(TAG, "COLLECT_OUT failed: ${t.message}", t)
                }
            }

            ACTION_LIST_OUT -> {
                if (sandbox == null) {
                    Log.e(TAG, "LIST_OUT: sandbox unavailable")
                    return
                }
                try {
                    val list = sandbox.listProbeOutput()
                    list.forEach {
                        Log.i(
                            TAG,
                            "OUT ${it.instanceId} ${it.name} ${it.bytes} sha=${it.sha256.take(8)}"
                        )
                    }
                    Log.i(TAG, "LIST_OUT done files=${list.size}")
                } catch (t: Throwable) {
                    Log.e(TAG, "LIST_OUT failed: ${t.message}", t)
                }
            }

            ACTION_CAT_OUT -> {
                if (sandbox == null) {
                    Log.e(TAG, "CAT_OUT: sandbox unavailable")
                    return
                }
                val instance = intent.getStringExtra("instance")
                val name = intent.getStringExtra("name")
                if (instance.isNullOrBlank() || name.isNullOrBlank()) {
                    Log.w(TAG, "CAT_OUT: missing --es instance / --es name")
                    return
                }
                val bytes = sandbox.readProbeOutput(instance, name)
                if (bytes == null) {
                    Log.e(
                        TAG,
                        "CAT_OUT failed: invalid or missing instance=$instance name=$name " +
                            "(instance 只允许字母数字._- 且不含 ..；name 必须白名单)"
                    )
                    return
                }
                emitOutChunks(instance, name, bytes)
            }

            ACTION_SPOOF_EXEMPT_ADD -> {
                val pkg = intent.getStringExtra("pkg")
                if (pkg.isNullOrBlank()) {
                    Log.w(TAG, "SPOOF_EXEMPT_ADD: missing --es pkg")
                    return
                }
                val changed = com.nextvm.core.model.PathSpoofConfig.setGuestExempt(pkg, true)
                Log.i(
                    TAG,
                    "SPOOF_EXEMPT_ADD $pkg changed=$changed " +
                        "list=${com.nextvm.core.model.PathSpoofConfig.exemptList()} " +
                        "（重启容器/guest 后生效）"
                )
            }

            ACTION_SPOOF_EXEMPT_REMOVE -> {
                val pkg = intent.getStringExtra("pkg")
                if (pkg.isNullOrBlank()) {
                    Log.w(TAG, "SPOOF_EXEMPT_REMOVE: missing --es pkg")
                    return
                }
                val changed = com.nextvm.core.model.PathSpoofConfig.setGuestExempt(pkg, false)
                Log.i(
                    TAG,
                    "SPOOF_EXEMPT_REMOVE $pkg changed=$changed " +
                        "list=${com.nextvm.core.model.PathSpoofConfig.exemptList()} " +
                        "（重启容器/guest 后生效）"
                )
            }

            ACTION_SPOOF_EXEMPT_LIST -> {
                val list = com.nextvm.core.model.PathSpoofConfig.exemptList()
                Log.i(
                    TAG,
                    "SPOOF_EXEMPT_LIST count=${list.size} " +
                        "loaded=${com.nextvm.core.model.PathSpoofConfig.isLoaded()}"
                )
                list.forEach { Log.i(TAG, "SPOOF_EXEMPT pkg=$it") }
            }

            ACTION_IDENTITY_GEN, ACTION_IDENTITY_SHOW, ACTION_IDENTITY_SET -> {
                handleIdentityCommand(action, intent, context, sandbox)
            }

            ACTION_PERMISSION_SHOW, ACTION_PERMISSION_SET, ACTION_PERMISSION_CLEAR -> {
                handlePermissionCommand(action, intent, context, sandbox, engine)
            }

            ACTION_POLICY_GET -> {
                val pkg = intent.getStringExtra("pkg")
                if (pkg.isNullOrBlank()) {
                    Log.w(TAG, "POLICY_GET: missing --es pkg")
                    return
                }
                val service = intent.getStringExtra("service")
                    ?: com.nextvm.core.model.NotifPolicy.SERVICE_NOTIFICATION
                val (mode, source) = com.nextvm.core.model.NotifPolicy.modeWithSource(pkg, service)
                Log.i(TAG, "POLICY_GET pkg=$pkg service=$service mode=$mode source=$source")
            }

            ACTION_POLICY_SET -> {
                val pkg = intent.getStringExtra("pkg")
                val mode = intent.getStringExtra("mode")
                if (pkg.isNullOrBlank() || mode.isNullOrBlank()) {
                    Log.w(TAG, "POLICY_SET: missing --es pkg / --es mode")
                    return
                }
                val service = intent.getStringExtra("service")
                    ?: com.nextvm.core.model.NotifPolicy.SERVICE_NOTIFICATION
                val ok = com.nextvm.core.model.NotifPolicy.setPerApp(pkg, service, mode)
                val (eff, source) = com.nextvm.core.model.NotifPolicy.modeWithSource(pkg, service)
                Log.i(
                    TAG,
                    "POLICY_SET pkg=$pkg service=$service mode=$mode ok=$ok " +
                        "effective=$eff source=$source（重启 guest 后生效）"
                )
            }

            ACTION_POLICY_CLEAR -> {
                val pkg = intent.getStringExtra("pkg")
                if (pkg.isNullOrBlank()) {
                    Log.w(TAG, "POLICY_CLEAR: missing --es pkg")
                    return
                }
                val service = intent.getStringExtra("service")
                    ?: com.nextvm.core.model.NotifPolicy.SERVICE_NOTIFICATION
                val removed = com.nextvm.core.model.NotifPolicy.clearPerApp(pkg, service)
                Log.i(TAG, "POLICY_CLEAR pkg=$pkg service=$service removed=$removed")
            }

            ACTION_POLICY_GLOBAL -> {
                val mode = intent.getStringExtra("mode")
                if (mode.isNullOrBlank()) {
                    Log.w(TAG, "POLICY_GLOBAL: missing --es mode")
                    return
                }
                val service = intent.getStringExtra("service")
                    ?: com.nextvm.core.model.NotifPolicy.SERVICE_NOTIFICATION
                val ok = com.nextvm.core.model.NotifPolicy.setGlobal(service, mode)
                Log.i(TAG, "POLICY_GLOBAL service=$service mode=$mode ok=$ok（重启 guest 后生效）")
            }

            ACTION_POLICY_GROUP -> {
                val group = intent.getStringExtra("group")
                val mode = intent.getStringExtra("mode")
                if (group.isNullOrBlank() || mode.isNullOrBlank()) {
                    Log.w(TAG, "POLICY_GROUP: missing --es group / --es mode")
                    return
                }
                val service = intent.getStringExtra("service")
                    ?: com.nextvm.core.model.NotifPolicy.SERVICE_NOTIFICATION
                val pkgsRaw = intent.getStringExtra("packages")
                val pkgs = pkgsRaw?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }
                val ok = com.nextvm.core.model.NotifPolicy.setGroup(group, service, mode, pkgs)
                Log.i(TAG, "POLICY_GROUP group=$group service=$service mode=$mode ok=$ok pkgs=$pkgs（重启 guest 后生效）")
            }

            ACTION_POLICY_LIST -> {
                Log.i(
                    TAG,
                    "POLICY_LIST loaded=${com.nextvm.core.model.NotifPolicy.isLoaded()}"
                )
                com.nextvm.core.model.NotifPolicy.snapshot().lineSequence()
                    .filter { it.isNotBlank() }
                    .forEach { Log.i(TAG, "POLICY $it") }
            }

            ACTION_CONTENT_ROOT_ADD -> {
                val pkg = intent.getStringExtra("pkg")
                if (pkg.isNullOrBlank()) {
                    Log.w(TAG, "CONTENT_ROOT_ADD: missing --es pkg")
                    return
                }
                val changed =
                    com.nextvm.core.model.PathSpoofConfig.setExternalContentListed(pkg, true)
                Log.i(
                    TAG,
                    "CONTENT_ROOT_ADD $pkg changed=$changed " +
                        "list=${com.nextvm.core.model.PathSpoofConfig.externalContentList()} " +
                        "（重启 guest 后生效）"
                )
            }

            ACTION_CONTENT_ROOT_REMOVE -> {
                val pkg = intent.getStringExtra("pkg")
                if (pkg.isNullOrBlank()) {
                    Log.w(TAG, "CONTENT_ROOT_REMOVE: missing --es pkg")
                    return
                }
                val changed =
                    com.nextvm.core.model.PathSpoofConfig.setExternalContentListed(pkg, false)
                Log.i(
                    TAG,
                    "CONTENT_ROOT_REMOVE $pkg changed=$changed " +
                        "list=${com.nextvm.core.model.PathSpoofConfig.externalContentList()} " +
                        "（重启 guest 后生效）"
                )
            }

            ACTION_CONTENT_ROOT_LIST -> {
                val list = com.nextvm.core.model.PathSpoofConfig.externalContentList()
                Log.i(
                    TAG,
                    "CONTENT_ROOT_LIST count=${list.size} " +
                        "loaded=${com.nextvm.core.model.PathSpoofConfig.isLoaded()}"
                )
                list.forEach { Log.i(TAG, "CONTENT_ROOT pkg=$it") }
            }

            ACTION_TIER_SET -> {
                val pkg = intent.getStringExtra("pkg")
                val tier = intent.getStringExtra("tier")
                if (pkg.isNullOrBlank() || tier.isNullOrBlank()) {
                    Log.w(TAG, "TIER_SET: missing --es pkg / --es tier")
                    return
                }
                if (!com.nextvm.core.model.PathSpoofConfig.TIERS.contains(tier.lowercase())) {
                    Log.w(
                        TAG,
                        "TIER_SET rejected: $tier (可选 " +
                            com.nextvm.core.model.PathSpoofConfig.TIERS.joinToString("/") + ")"
                    )
                    return
                }
                val changed = com.nextvm.core.model.PathSpoofConfig.setTier(pkg, tier)
                Log.i(
                    TAG,
                    "TIER_SET $pkg=$tier changed=$changed " +
                        "list=${com.nextvm.core.model.PathSpoofConfig.tierList()} " +
                        "（重启 guest 后生效）"
                )
            }

            ACTION_TIER_LIST -> {
                val list = com.nextvm.core.model.PathSpoofConfig.tierList()
                Log.i(
                    TAG,
                    "TIER_LIST count=${list.size} " +
                        "loaded=${com.nextvm.core.model.PathSpoofConfig.isLoaded()}"
                )
                list.forEach { Log.i(TAG, "TIER ${it.first}=${it.second}") }
            }

            ACTION_DIAG_ROOT_ADD -> {
                val path = intent.getStringExtra("path")
                if (path.isNullOrBlank()) {
                    Log.w(TAG, "DIAG_ROOT_ADD: missing --es path")
                    return
                }
                val reject = com.nextvm.core.model.PathSpoofConfig.rejectDiagRoot(path)
                if (reject != null) {
                    Log.w(TAG, "DIAG_ROOT_ADD rejected: $path ($reject)")
                    return
                }
                val changed = com.nextvm.core.model.PathSpoofConfig.addDiagRoot(path)
                Log.i(
                    TAG,
                    "DIAG_ROOT_ADD $path changed=$changed " +
                        "list=${com.nextvm.core.model.PathSpoofConfig.diagRootList()} " +
                        "（重启 guest 后生效）"
                )
            }

            ACTION_DIAG_ROOT_REMOVE -> {
                val path = intent.getStringExtra("path")
                if (path.isNullOrBlank()) {
                    Log.w(TAG, "DIAG_ROOT_REMOVE: missing --es path")
                    return
                }
                val changed = com.nextvm.core.model.PathSpoofConfig.removeDiagRoot(path)
                Log.i(
                    TAG,
                    "DIAG_ROOT_REMOVE $path changed=$changed " +
                        "list=${com.nextvm.core.model.PathSpoofConfig.diagRootList()} " +
                        "（重启 guest 后生效）"
                )
            }

            ACTION_DIAG_ROOT_LIST -> {
                val list = com.nextvm.core.model.PathSpoofConfig.diagRootList()
                Log.i(
                    TAG,
                    "DIAG_ROOT_LIST count=${list.size} " +
                        "loaded=${com.nextvm.core.model.PathSpoofConfig.isLoaded()}"
                )
                list.forEach { Log.i(TAG, "DIAG_ROOT $it") }
            }

            ACTION_SELF_CHECK -> {
                val line = try {
                    // --es instance <instanceId>：额外给该 guest 写自检请求（guest 下次 resume 时跑）
                    engine.selfCheck(intent.getStringExtra("instance"))
                } catch (t: Throwable) {
                    "hookcheck failed ${t.javaClass.simpleName}: ${t.message}"
                }
                Log.i(TAG, "SELF_CHECK -> $line")
            }

            else -> Log.w(TAG, "unknown action: $action")
        }
    }

    /**
     * 把文件内容分块 base64 打到 logcat。
     *
     * 格式与探针的 `REPORT v1 part i/n` 同构，[tools/extract-report.py] 的分块还原逻辑
     * 可以直接复用；`end` 行带 sha256，便于校验完整性。
     */
    private fun emitOutChunks(instance: String, name: String, bytes: ByteArray) {
        // logcat 单行上限约 4076 字符（LOGGER_ENTRY_MAX_PAYLOAD）。
        // 原始 3KB -> base64 4096 字符会被截断（实测 part 长度 4033，不是 4 的倍数）。
        // 取 2KB -> base64 2732 字符，稳在限额内。
        val chunkSize = 2 * 1024
        val total = if (bytes.isEmpty()) 0 else (bytes.size + chunkSize - 1) / chunkSize
        for (i in 0 until total) {
            val from = i * chunkSize
            val to = minOf(from + chunkSize, bytes.size)
            val b64 = Base64.encodeToString(bytes.copyOfRange(from, to), Base64.NO_WRAP)
            Log.i(TAG, "OUTCHUNK v1 part ${i + 1}/$total $b64")
        }
        val sha = try {
            val md = java.security.MessageDigest.getInstance("SHA-256")
            md.update(bytes)
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (t: Throwable) {
            "?"
        }
        Log.i(
            TAG,
            "OUTCHUNK v1 end instance=$instance name=$name parts=$total bytes=${bytes.size} sha=$sha"
        )
    }

    private fun handleIdentityCommand(
        action: String,
        intent: Intent,
        context: Context,
        sandbox: SandboxManager?
    ) {
        val instance = intent.getStringExtra("instance")
        val cmd = action.substringAfterLast('.')
        if (instance.isNullOrBlank()) {
            Log.w(TAG, "$cmd: missing --es instance")
            return
        }
        if (sandbox == null) {
            Log.w(TAG, "$cmd: sandbox unavailable")
            DiagnosticsHolder.stage("identity", "cmd=$cmd instance=$instance sandbox=null")
            return
        }
        val file = IdentityFile.fileOf(sandbox.getAppDir(instance))
        when (action) {
            ACTION_IDENTITY_GEN -> {
                val mode = intent.getStringExtra("androidIdMode") ?: "derive"
                val hostId = runCatching {
                    Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
                }.getOrNull()
                val androidId = if (mode == "host") hostId else DeviceIdentityDeriver.androidId(instance)
                val imeiArg = intent.getStringExtra("imei")
                var identity = IdentityFile.read(file) ?: DeviceIdentity(instanceId = instance)
                identity = identity.copy(instanceId = instance, generatedFrom = "host")
                    .withField(DeviceIdentity.KEY_MODEL, Build.MODEL, IdentitySources.INHERIT)
                    .withField(DeviceIdentity.KEY_BRAND, Build.BRAND, IdentitySources.INHERIT)
                    .withField(
                        DeviceIdentity.KEY_SDK_INT,
                        Build.VERSION.SDK_INT.toString(),
                        IdentitySources.INHERIT
                    )
                    .withField(
                        DeviceIdentity.KEY_ANDROID_ID,
                        androidId,
                        if (mode == "host") IdentitySources.INHERIT else IdentitySources.DERIVE
                    )
                    .withField(
                        DeviceIdentity.KEY_IMEI_MODE,
                        if (imeiArg != null) "manual" else "null",
                        IdentitySources.CONFIG
                    )
                    .withField(
                        DeviceIdentity.KEY_IMEI,
                        imeiArg,
                        if (imeiArg != null) IdentitySources.MANUAL else IdentitySources.NULL
                    )
                val ok = IdentityFile.write(file, identity)
                DiagnosticsHolder.stage(
                    "identity",
                    "gen instance=$instance ok=$ok mode=$mode " +
                        "inherited=[model,brand,sdkInt] derived=[androidId] " +
                        "null=[${if (imeiArg == null) "imei" else ""}]"
                )
                Log.i(TAG, "IDENTITY_GEN instance=$instance ok=$ok path=${file.absolutePath}")
            }

            ACTION_IDENTITY_SHOW -> {
                val id = IdentityFile.read(file)
                if (id == null) {
                    DiagnosticsHolder.stage("identity", "show instance=$instance found=false")
                    Log.i(TAG, "IDENTITY_SHOW instance=$instance found=false")
                    return
                }
                DiagnosticsHolder.stage(
                    "identity",
                    "show instance=$instance found=true fields=${id.fields.size} " +
                        "generatedFrom=${id.generatedFrom}"
                )
                id.fields.forEach { (key, field) ->
                    Log.i(
                        TAG,
                        "IDENTITY_FIELD key=$key value=${maskIdentityValue(field.value)} source=${field.source}"
                    )
                }
            }

            ACTION_IDENTITY_SET -> {
                val key = intent.getStringExtra("key")
                val value = intent.getStringExtra("value")
                if (key.isNullOrBlank()) {
                    Log.w(TAG, "IDENTITY_SET: missing --es key")
                    return
                }
                val base = IdentityFile.read(file) ?: DeviceIdentity(instanceId = instance)
                val updated = base.withField(key, value, IdentitySources.MANUAL)
                val ok = IdentityFile.write(file, updated)
                DiagnosticsHolder.stage(
                    "identity",
                    "set instance=$instance key=$key value=${maskIdentityValue(value)} ok=$ok"
                )
                Log.i(TAG, "IDENTITY_SET instance=$instance key=$key ok=$ok")
            }
        }
    }

    private fun handlePermissionCommand(
        action: String,
        intent: Intent,
        context: Context,
        sandbox: SandboxManager?,
        engine: VirtualEngine
    ) {
        val cmd = action.substringAfterLast('.')
        val pkg = intent.getStringExtra("pkg")
        var instance = intent.getStringExtra("instance")
        if (instance.isNullOrBlank() && !pkg.isNullOrBlank()) {
            instance = engine.getInstalledApps().firstOrNull { it.packageName == pkg }?.instanceId
        }
        val dir = instance?.let { sandbox?.getAppDir(it) }
        val global = GlobalPermissionConfigStore.load(context)
        val guest = if (dir != null) GuestPermissionConfigStore.load(dir) else GuestPermissionConfig()

        when (action) {
            ACTION_PERMISSION_SHOW -> {
                DiagnosticsHolder.stage(
                    "perm",
                    "show pkg=${pkg ?: "?"} instance=${instance ?: "?"} " +
                        "global[default=${global.defaultMode} unknown=${global.unknownPermission} " +
                        "grant=${global.grant.size} deny=${global.deny.size}] " +
                        "guest[mode=${guest.mode} grant=${guest.grant.size} deny=${guest.deny.size}] " +
                        "used=${if (pkg != null) UsedPermissionTracker.used(pkg).size else 0}"
                )
                Log.i(TAG, "PERMISSION_SHOW global default=${global.defaultMode} unknown=${global.unknownPermission} " +
                    "grant=${global.grant} deny=${global.deny}")
                Log.i(TAG, "PERMISSION_SHOW guest mode=${guest.mode} grant=${guest.grant} deny=${guest.deny} " +
                    "dir=${dir?.absolutePath ?: "null"}")
                if (pkg != null) {
                    val app = engine.getInstalledApps().firstOrNull { it.packageName == pkg }
                    Log.i(TAG, "PERMISSION_SHOW pkg=$pkg declared=${app?.requestedPermissions?.size ?: -1} " +
                        "used=${UsedPermissionTracker.used(pkg)}")
                }
            }

            ACTION_PERMISSION_SET -> {
                val scope = intent.getStringExtra("scope") ?: "guest"
                val mode = intent.getStringExtra("mode")
                val grantCsv = intent.getStringExtra("grant")
                val denyCsv = intent.getStringExtra("deny")
                if (scope == "global") {
                    val cfg = PermissionPolicyConfig(
                        defaultMode = mode ?: global.defaultMode,
                        grant = if (grantCsv != null) csvSet(grantCsv) else global.grant,
                        deny = if (denyCsv != null) csvSet(denyCsv) else global.deny,
                        unknownPermission = intent.getStringExtra("unknownPermission")
                            ?: global.unknownPermission
                    )
                    val ok = GlobalPermissionConfigStore.write(context, cfg)
                    DiagnosticsHolder.stage(
                        "perm",
                        "set scope=global ok=$ok default=${cfg.defaultMode} unknown=${cfg.unknownPermission} " +
                            "grant=${cfg.grant.size} deny=${cfg.deny.size}"
                    )
                    Log.i(TAG, "PERMISSION_SET scope=global ok=$ok default=${cfg.defaultMode}")
                } else {
                    if (dir == null) {
                        Log.w(TAG, "PERMISSION_SET: guest scope needs --es instance (or resolvable --es pkg)")
                        return
                    }
                    val cfg = GuestPermissionConfig(
                        mode = mode ?: guest.mode,
                        grant = if (grantCsv != null) csvSet(grantCsv) else guest.grant,
                        deny = if (denyCsv != null) csvSet(denyCsv) else guest.deny
                    )
                    val ok = GuestPermissionConfigStore.write(dir, cfg)
                    DiagnosticsHolder.stage(
                        "perm",
                        "set scope=guest instance=$instance ok=$ok mode=${cfg.mode} " +
                            "grant=${cfg.grant.size} deny=${cfg.deny.size}"
                    )
                    Log.i(TAG, "PERMISSION_SET scope=guest instance=$instance ok=$ok mode=${cfg.mode}")
                }
            }

            ACTION_PERMISSION_CLEAR -> {
                val scope = intent.getStringExtra("scope") ?: "guest"
                if (scope == "global") {
                    val f = GlobalPermissionConfigStore.fileOf(context)
                    val ok = f.delete()
                    GlobalPermissionConfigStore.clearCache()
                    DiagnosticsHolder.stage("perm", "clear scope=global ok=$ok")
                    Log.i(TAG, "PERMISSION_CLEAR scope=global ok=$ok")
                } else {
                    if (dir == null) {
                        Log.w(TAG, "PERMISSION_CLEAR: guest scope needs --es instance")
                        return
                    }
                    val ok = GuestPermissionConfigStore.fileOf(dir).delete()
                    DiagnosticsHolder.stage("perm", "clear scope=guest instance=$instance ok=$ok")
                    Log.i(TAG, "PERMISSION_CLEAR scope=guest instance=$instance ok=$ok")
                }
            }
        }
    }

    private fun csvSet(csv: String?): Set<String> =
        csv?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.toSet() ?: emptySet()

    private fun maskIdentityValue(v: String?): String = when {
        v == null -> "null"
        v.length <= 6 -> v
        else -> v.take(4) + "…" + v.takeLast(2)
    }

    companion object {
        private const val TAG = "CmdReceiver"
        const val ACTION_INSTALL = "com.nextvm.cmd.INSTALL"
        const val ACTION_LAUNCH = "com.nextvm.cmd.LAUNCH"
        const val ACTION_LAUNCH_ACTIVITY = "com.nextvm.cmd.LAUNCH_ACTIVITY"
        /**
         * 等价于 Launcher 长按"新开"（`forceNewSession = true`）：借新 stub、开新窗口。
         *
         * `adb shell am broadcast -n com.nextvm.app/.CmdReceiver \
         *     -a com.nextvm.cmd.LAUNCH_NEW --es pkg mark.via`
         */
        const val ACTION_LAUNCH_NEW = "com.nextvm.cmd.LAUNCH_NEW"
        /**
         * 手动触发一次 `reconcileSlots()`（全量惰性回收），用于立即验证 STALE 是否被清。
         *
         * `adb shell am broadcast -n com.nextvm.app/.CmdReceiver -a com.nextvm.cmd.RECONCILE`
         */
        const val ACTION_RECONCILE = "com.nextvm.cmd.RECONCILE"
        /**
         * 把实例的窗口切到前台。
         *
         * `adb shell am broadcast -n com.nextvm.app/.CmdReceiver \
         *     -a com.nextvm.cmd.BRING_TO_FRONT --es instance <id> [--ei taskId N]`
         *
         * 不传 `taskId` 时取该实例的第一个窗口（多窗口精确选择排在"多任务适配"，不紧急）。
         */
        const val ACTION_BRING_TO_FRONT = "com.nextvm.cmd.BRING_TO_FRONT"
        const val ACTION_UNINSTALL = "com.nextvm.cmd.UNINSTALL"
        const val ACTION_STOP = "com.nextvm.cmd.STOP"
        /**
         * **测试专用**：只杀 guest 进程，不动租约/槽位/stub ⇒ 人为制造 STALE。
         *
         * `adb shell am broadcast -n com.nextvm.app/.CmdReceiver \
         *     -a com.nextvm.cmd.KILL_PROCESS_ONLY --es instance <instanceId>`
         *
         * 为什么需要它：正常使用中 STALE 来自"guest 自己退出 / 崩溃 / 系统回收"，
         * 都不受外部控制；而 `run-as` 域 kill `untrusted_app` 域进程会被 SELinux 拒绝。
         */
        const val ACTION_KILL_PROCESS_ONLY = "com.nextvm.cmd.KILL_PROCESS_ONLY"
        const val ACTION_LIST = "com.nextvm.cmd.LIST"
        /**
         * 列出当前实例与它们各自的 task（只读，幂等）。
         *
         * `adb shell am broadcast -n com.nextvm.app/.CmdReceiver -a com.nextvm.cmd.TASKS`
         * 输出 `SLOT slot=… state=… instance=… tasks=N` + 每个 `TASK taskId=… numActivities=… top=…`。
         * **只读**：不调 `reconcileSlots`（那是全量清理，有副作用）。
         */
        const val ACTION_TASKS = "com.nextvm.cmd.TASKS"

        // --- 探针输出导出（P0-2）---
        const val ACTION_COLLECT_OUT = "com.nextvm.cmd.COLLECT_OUT"
        const val ACTION_LIST_OUT = "com.nextvm.cmd.LIST_OUT"
        const val ACTION_CAT_OUT = "com.nextvm.cmd.CAT_OUT"

        // --- 路径欺骗豁免（2026-11-25）---
        // 豁免 = 不做任何路径形态欺骗（不产生合成路径），但仍隔离到沙箱
        // 注意：改完需重启容器/guest 才生效
        const val ACTION_TIER_SET = "com.nextvm.cmd.TIER_SET"
    const val ACTION_TIER_LIST = "com.nextvm.cmd.TIER_LIST"
    const val ACTION_DIAG_ROOT_ADD = "com.nextvm.cmd.DIAG_ROOT_ADD"
    const val ACTION_DIAG_ROOT_REMOVE = "com.nextvm.cmd.DIAG_ROOT_REMOVE"
    const val ACTION_DIAG_ROOT_LIST = "com.nextvm.cmd.DIAG_ROOT_LIST"
    const val ACTION_CONTENT_ROOT_ADD = "com.nextvm.cmd.CONTENT_ROOT_ADD"
    const val ACTION_CONTENT_ROOT_REMOVE = "com.nextvm.cmd.CONTENT_ROOT_REMOVE"
    const val ACTION_CONTENT_ROOT_LIST = "com.nextvm.cmd.CONTENT_ROOT_LIST"
    const val ACTION_SPOOF_EXEMPT_ADD = "com.nextvm.cmd.SPOOF_EXEMPT_ADD"
        const val ACTION_SPOOF_EXEMPT_REMOVE = "com.nextvm.cmd.SPOOF_EXEMPT_REMOVE"
        const val ACTION_SPOOF_EXEMPT_LIST = "com.nextvm.cmd.SPOOF_EXEMPT_LIST"
        const val ACTION_IDENTITY_GEN = "com.nextvm.cmd.IDENTITY_GEN"
        const val ACTION_IDENTITY_SHOW = "com.nextvm.cmd.IDENTITY_SHOW"
        const val ACTION_IDENTITY_SET = "com.nextvm.cmd.IDENTITY_SET"
        const val ACTION_PERMISSION_SHOW = "com.nextvm.cmd.PERMISSION_SHOW"
        const val ACTION_PERMISSION_SET = "com.nextvm.cmd.PERMISSION_SET"
        const val ACTION_PERMISSION_CLEAR = "com.nextvm.cmd.PERMISSION_CLEAR"

        // 系统服务代理策略（见 docs/设计/设计-系统服务代理的欺骗策略.md §1.5）
        const val ACTION_POLICY_GET = "com.nextvm.cmd.POLICY_GET"
        const val ACTION_POLICY_SET = "com.nextvm.cmd.POLICY_SET"
        const val ACTION_POLICY_CLEAR = "com.nextvm.cmd.POLICY_CLEAR"
        const val ACTION_POLICY_GLOBAL = "com.nextvm.cmd.POLICY_GLOBAL"
        const val ACTION_POLICY_GROUP = "com.nextvm.cmd.POLICY_GROUP"
        const val ACTION_POLICY_LIST = "com.nextvm.cmd.POLICY_LIST"

        // --- 容器自检（2026-11-25）---
        // 主动执行：临时规则命中/移除、写入落沙箱、未知路径不误改、诊断通道可写、配置可读
        const val ACTION_SELF_CHECK = "com.nextvm.cmd.SELF_CHECK"
    }
}
