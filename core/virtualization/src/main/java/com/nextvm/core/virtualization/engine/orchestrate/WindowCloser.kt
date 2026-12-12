package com.nextvm.core.virtualization.engine.orchestrate

import android.content.Context
import com.nextvm.core.common.diagnostics.DiagnosticsHolder
import com.nextvm.core.virtualization.process.SlotStateFacade
import com.nextvm.core.virtualization.process.SlotStatus
import com.nextvm.core.virtualization.process.SlotStatusProbe
import com.nextvm.core.virtualization.engine.StubRegistry

/**
 * L1 窗口关闭层（P2-3 块 2-a）：关 task、归还已无 task 指向的 stub、按实例/槽关窗口。
 *
 * 只关窗口，**不杀进程**（那是 `stopApp` 的职责）。
 * 镜像文档：`docs/代码镜像/core/virtualization/engine/WindowCloser.md`
 */
class WindowCloser(
    private val context: Context,
    private val slotStateFacade: SlotStateFacade,
    private val stubRegistryProvider: () -> StubRegistry?,
    private val slotStatusOf: (Int) -> SlotStatus?,
) {

    /** 关一个 task；成功则归还它独占的 stub。 */
    fun closeWindow(taskId: Int): Boolean {
        if (taskId <= 0) return false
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

    /** 归还一个已无 task 指向的 stub（stub 占用 + 租约必须成对清）。 */
    fun releaseStubIfUnused(stubClass: String?) {
        if (stubClass.isNullOrBlank()) return
        val registry = stubRegistryProvider() ?: return
        val stillUsed = runCatching { SlotStatusProbe.appTasks(context) }
            .getOrDefault(emptyList())
            .any { it.topComponent == stubClass }
        if (stillUsed) return
        registry.releaseStub(stubClass)
        val lease = slotStateFacade.releaseStubByClass(stubClass)
        DiagnosticsHolder.stage(
            "slot",
            "released stub=$stubClass leaseSlot=${lease?.slot ?: "-"} " +
                "instance=${lease?.instanceId ?: "-"}",
        )
    }

    /** 关某实例的全部 task（逐个清，不杀进程）；返回关闭数。判据是 `INSTANCE_ID`。 */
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

    /** 按 slot 关窗口：先按 instanceId，清到 0 个时退回按 taskRefs（CONFLICT 兜底）。 */
    @Synchronized
    fun closeWindowsOfSlot(slot: Int): Int {
        val st = slotStatusOf(slot)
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
}
