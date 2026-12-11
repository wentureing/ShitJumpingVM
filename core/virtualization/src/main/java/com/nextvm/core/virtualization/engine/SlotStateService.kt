package com.nextvm.core.virtualization.engine

import android.content.Context
import com.nextvm.core.common.DebugTrace
import com.nextvm.core.common.diagnostics.DiagnosticsHolder
import com.nextvm.core.model.VirtualApp
import com.nextvm.core.virtualization.process.SlotLeaseRegistry
import com.nextvm.core.virtualization.process.SlotReconciler
import com.nextvm.core.virtualization.process.SlotState
import com.nextvm.core.virtualization.process.SlotStateFacade
import com.nextvm.core.virtualization.process.SlotStatus
import com.nextvm.core.virtualization.process.SlotStatusProbe

/**
 * 槽位状态的查询与回收（P2-3 块 2）。
 *
 * 镜像文档：`docs/代码镜像/core/virtualization/engine/SlotStateService.md`
 */
class SlotStateService(
    private val context: Context,
    private val facade: SlotStateFacade,
    private val slotLeases: SlotLeaseRegistry,
    private val processManagerProvider: () -> VirtualProcessManager?,
    private val stubRegistryProvider: () -> StubRegistry?,
    private val runningApps: MutableMap<String, Int>,
    private val findApp: (String) -> VirtualApp?,
    private val updateAppState: (String, (VirtualApp) -> VirtualApp) -> Unit,
    private val closeWindowsOfSlot: (Int) -> Int,
    private val onStage: (String) -> Unit,
) {

    private var lastSlotStatus: List<SlotStatus> = emptyList()
    private var lastSlotStatusAtMs = 0L

    /** 只读：当前各 process slot 的真实状态（不回收、不归还、不启动任何东西）。 */
    @Synchronized
    fun slotStatus(force: Boolean = false): List<SlotStatus> {
        val now = System.currentTimeMillis()
        if (!force && now - lastSlotStatusAtMs < SLOT_STATUS_TTL_MS) return lastSlotStatus
        val records = facade.records(runningApps.keys) { id -> findApp(id)?.packageName }
        val result = runCatching {
            val (procs, tasks) = SlotStatusProbe.snapshot(context)
            val leases = facade.leases(slotLeases.all())
            val legacyOnly = facade.legacyOnlyCount(slotLeases.all())
            DiagnosticsHolder.stage(
                "slot",
                "slot-source registry=${facade.registrySize()} legacyOnly=$legacyOnly total=${leases.size}",
            )
            SlotReconciler.reconcile(
                leases = leases,
                procs = procs,
                tasks = tasks,
                records = records,
            ).statuses
        }.getOrElse { t ->
            val msg = "slotStatus failed: " + t.javaClass.simpleName + ": " + t.message
            DiagnosticsHolder.error("slot", msg, t)
            DebugTrace.fail("slot", msg)
            emptyList()
        }
        lastSlotStatus = result
        lastSlotStatusAtMs = now
        return result
    }

    /** 收养"活孤儿"（无租约但有进程 + 有 task）；返回收养数。 */
    @Synchronized
    fun adoptOrphans(): Int {
        val appTasks = runCatching { SlotStatusProbe.appTasks(context) }.getOrDefault(emptyList())
        val orphanSlots = slotStatus(force = true).filter { it.state == SlotState.ORPHAN }
        if (orphanSlots.isNotEmpty()) {
            val pm = processManagerProvider()
            val detail = orphanSlots.joinToString(",") { st ->
                val task = appTasks.firstOrNull { it.slot == st.slot }
                "slot=${st.slot}:pm=${pm?.getInstanceForSlot(st.slot) ?: "-"}" +
                    ":intent=${task?.instanceId ?: "-"}"
            }
            onStage("adopt-scan orphans=[$detail]")
        }
        var adopted = 0
        for (st in slotStatus(force = true)) {
            if (st.state != SlotState.ORPHAN) continue
            val taskSnapshot = appTasks.firstOrNull { it.slot == st.slot }
            val stub = taskSnapshot?.topComponent
            val pm = processManagerProvider()
            val pmInstanceId = pm?.getInstanceForSlot(st.slot)
            val intentInstanceId = taskSnapshot?.instanceId
            val instanceId = pmInstanceId ?: intentInstanceId
            val via = when {
                pmInstanceId != null -> "pm"
                intentInstanceId != null -> "intent"
                else -> "-"
            }
            if (stub == null || instanceId == null) {
                onStage(
                    "orphan-remains slot=${st.slot} pid=${st.pid} " +
                        "taskStub=${stub ?: "-"} pmInstance=${pmInstanceId ?: "-"} " +
                        "intentInstance=${intentInstanceId ?: "-"}",
                )
                continue
            }
            slotLeases.acquire(st.slot, instanceId, stub)
            runCatching { stubRegistryProvider()?.markInUse(stub) }
            runningApps[instanceId] = st.slot
            updateAppState(instanceId) { it.copy(isRunning = true) }
            facade.attachState(
                instanceId,
                findApp(instanceId)?.packageName ?: instanceId.substringBefore('_'),
                st.slot,
                stub,
                "adopt",
            )
            adopted++
            onStage("adopted orphan slot=${st.slot} instance=$instanceId stub=$stub pid=${st.pid} via=$via")
        }
        return adopted
    }

    /** 全量惰性回收：先收养活孤儿，再按三阶段清理 STALE；返回被回收的租约数。 */
    @Synchronized
    fun reconcileSlots(): Int {
        val adopted = runCatching { adoptOrphans() }.getOrElse { 0 }
        val plan = runCatching {
            val records = facade.records(runningApps.keys) { id -> findApp(id)?.packageName }
            val (procs, tasks) = SlotStatusProbe.snapshot(context)
            SlotReconciler.reconcile(
                leases = facade.leases(slotLeases.all()),
                procs = procs,
                tasks = tasks,
                records = records,
            )
        }.getOrElse { t ->
            DiagnosticsHolder.error("slot", "reconcileSlots failed: " + t.javaClass.simpleName, t)
            return 0
        }
        if (plan.releaseLeases.isEmpty() && plan.releaseStubsForSlots.isEmpty()) return 0
        val closedBySlot = plan.releaseStubsForSlots.associateWith { slot ->
            runCatching { closeWindowsOfSlot(slot) }.getOrDefault(0)
        }
        for (lease in plan.releaseLeases) {
            slotLeases.release(lease.instanceId)
            runningApps.remove(lease.instanceId)
            facade.detachState(lease.instanceId, "reclaim")
            updateAppState(lease.instanceId) { it.copy(isRunning = false) }
        }
        for (slot in plan.releaseStubsForSlots) {
            val closed = closedBySlot[slot] ?: 0
            DiagnosticsHolder.stage("slot", "reconcile cleanup-slot slot=$slot closedTasks=$closed")
            if (stubRegistryProvider() == null || runningApps.values.any { it == slot }) continue
            stubRegistryProvider()?.releaseAllStubsForSlot(slot)
            processManagerProvider()?.releaseSlot(slot)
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

    private companion object {
        const val SLOT_STATUS_TTL_MS = 250L
    }
}
