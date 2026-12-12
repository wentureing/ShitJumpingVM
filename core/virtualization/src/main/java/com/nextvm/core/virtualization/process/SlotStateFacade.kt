package com.nextvm.core.virtualization.process

/**
 * 未接线（P1 契约层，Phase 3 接入）。
 *
 * 实例状态读写的唯一收口：attach/detach 策略、registry 与旧租约的合并、按 slot 注销。
 * 镜像文档：`docs/代码镜像/core/virtualization/process/SlotStateFacade.md`
 */
class SlotStateFacade(
    private val registry: InstanceRuntimeRegistry,
    private val onEvent: (String) -> Unit = {},
) {

    /** 登记实例：幂等；slot 与既有记录不同时先 detach 再重建（自愈）。 */
    fun attachState(
        instanceId: String,
        packageName: String,
        slot: Int,
        stub: String?,
        source: String,
        state: InstanceState = InstanceState.INSTALLED,
    ): InstanceRuntime {
        var runtime = registry.attach(instanceId, packageName, slot)
        if (runtime.slot != slot) {
            registry.detach(instanceId)
            runtime = registry.attach(instanceId, packageName, slot)
            onEvent("state-reattach src=$source instance=$instanceId slot=$slot")
        }
        // 安装（INSTALLED）与启动（RUNNING）必须可区分：reconcile 只能回收"曾经启动过"的实例，
        // 否则容器启动时把"已安装未启动"的全判成 STALE ⇒ 回收 + SIGKILL（D9 的根因）。
        if (state != InstanceState.INSTALLED) registry.setState(instanceId, state)
        val claimed = stub?.let { registry.claimStub(instanceId, listOf(it)) }
        onEvent(
            "state-attach src=$source instance=$instanceId slot=${runtime.slot} " +
                "stub=${stub ?: "-"} claimed=${if (stub == null) "-" else claimed ?: "CONFLICT"}",
        )
        return runtime
    }

    /** 注销实例（幂等）；返回被注销的记录（null = 本来就没有）。 */
    fun detachState(instanceId: String, source: String): InstanceRuntime? {
        val was = registry.detach(instanceId)
        onEvent("state-detach src=$source instance=$instanceId was=${was?.slot ?: "-"}")
        return was
    }

    /**
     * 租约视图：**registry 优先 + 旧租约兜底合并**（去重按 instanceId）。
     *
     * 不直接替换旧租约：registry 只覆盖本次 attach 过的实例，旧租约里可能还有
     * 没被 registry 覆盖的（如 `dropLease` 之后重建、或未来其它 acquire 路径）。
     */
    fun leases(legacy: List<SlotLease>): List<SlotLease> {
        val fromRegistry = registry.snapshot()
            // **只把"启动过"的实例当运行租约**：INSTALLED 是"已安装但从未启动"，
            // 它没有进程是正常的 —— 若当成租约，reconcile 会判 STALE 并 SIGKILL（D9）。
            .filter { it.state != InstanceState.INSTALLED }
            .map { rt ->
                SlotLease(
                    slot = rt.slot,
                    instanceId = rt.instanceId,
                    stubClassName = rt.stubs.firstOrNull() ?: "",
                    acquiredAtMs = rt.attachedAtMs,
                    taskId = rt.taskId,
                )
            }
        val covered = fromRegistry.mapTo(HashSet()) { it.instanceId }
        return fromRegistry + legacy.filter { it.instanceId !in covered }
    }

    /** registry 里没有、只存在于旧租约的实例数（判读"覆盖不全"）。 */
    fun legacyOnlyCount(legacy: List<SlotLease>): Int =
        legacy.count { registry.byInstance(it.instanceId) == null }

    /** 实例记录：registry ∪ [extraIds]，包名由调用方提供（门面不持有 installedApps）。 */
    fun records(
        extraIds: Collection<String> = emptyList(),
        packageNameOf: (String) -> String?,
    ): List<RecordSnapshot> {
        val ids = LinkedHashSet<String>()
        ids += registry.snapshot().map { it.instanceId }
        ids += extraIds
        return ids.mapNotNull { id -> packageNameOf(id)?.let { RecordSnapshot(id, it) } }
    }

    /** 注销挂在某 slot 上的全部实例（`closeSlot` 兜底用）；返回注销数。 */
    fun detachSlot(slot: Int): Int {
        val targets = registry.snapshot().filter { it.slot == slot }
        targets.forEach { detachState(it.instanceId, "close-slot-fallback") }
        return targets.size
    }

    /** registry 内实例数（打点用）。 */
    fun registrySize(): Int = registry.snapshot().size

    /** 该实例是否已登记（取代旧 `runningApps.containsKey`）。 */
    fun isAttached(instanceId: String): Boolean = registry.byInstance(instanceId) != null

    /** 该 slot 上是否还有已登记的实例（取代旧 `runningApps.values.any { it == slot }`）。 */
    fun hasInstanceInSlot(slot: Int): Boolean = registry.snapshot().any { it.slot == slot }

    /** 该 slot 上的实例 id（多实例时返回第一个；取代旧 `runningApps.entries.find`）。 */
    fun instanceInSlot(slot: Int): String? = registry.snapshot().firstOrNull { it.slot == slot }?.instanceId

    /** instanceId → slot 快照（取代旧 `getRunningApps()`）。 */
    fun runningSlots(): Map<String, Int> = registry.snapshot().associate { it.instanceId to it.slot }

    /** 该实例的租约（registry 优先、旧租约兜底）；无则 null（取代旧 `slotLeases.byInstance`）。 */
    fun leaseOf(instanceId: String, legacy: List<SlotLease>): SlotLease? =
        leases(legacy).firstOrNull { it.instanceId == instanceId }

    /** 该实例当前所在 slot（取代旧 `processManager.getSlotForInstance`）；未登记返回 -1。 */
    fun slotOf(instanceId: String): Int = registry.byInstance(instanceId)?.slot ?: -1

    /** 分一个空闲 slot 并登记（取代旧 `processManager.allocateSlot`）；无空闲返回 -1。 */
    @Synchronized
    fun allocateSlot(instanceId: String, packageName: String, stub: String? = null): Int {
        val occupied = registry.occupiedSlots().toSet()
        val slot = (0 until registry.maxSlots).firstOrNull { it !in occupied } ?: return -1
        attachState(instanceId, packageName, slot, stub, "allocate")
        return slot
    }

    /** 记下实例当前窗口的 taskId（取代 `slotLeases.noteTaskId`）。 */
    fun noteTaskId(instanceId: String, taskId: Int) = registry.noteTaskId(instanceId, taskId)

    /** 该实例占用的 stub 列表（取代 `slotLeases.stubsOfInstance`）。 */
    fun stubsOf(instanceId: String): List<String> = registry.stubsOfInstance(instanceId)

    /** 按 stub 类名反查并释放（取代 `slotLeases.releaseStub`）；返回占用它的实例。 */
    fun releaseStubByClass(stubClassName: String): SlotLease? =
        registry.releaseStubByClass(stubClassName)?.let { rt ->
            SlotLease(rt.slot, rt.instanceId, stubClassName, rt.attachedAtMs, rt.taskId)
        }
}
