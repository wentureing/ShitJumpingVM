package com.nextvm.core.virtualization.process

/**
 * 实例/进程运行时的唯一入口：两索引 + 原子领取 stub。
 *
 * 镜像文档：`docs/代码镜像/core/virtualization/process/InstanceRuntimeRegistry.md`
 */
class InstanceRuntimeRegistry(val maxSlots: Int) {

    private val byInstance = LinkedHashMap<String, InstanceRuntime>()
    private val processes = LinkedHashMap<Int, ProcessRuntime>()

    /** 登记实例；同实例幂等（不重复占 slot、不覆盖既有 stubs / attachedAtMs）。 */
    @Synchronized
    fun attach(
        instanceId: String,
        packageName: String,
        slot: Int,
        nowMs: Long = System.currentTimeMillis(),
    ): InstanceRuntime {
        byInstance[instanceId]?.let { return it }
        val runtime = InstanceRuntime(instanceId, packageName, slot, attachedAtMs = nowMs)
        byInstance[instanceId] = runtime
        processOfOrCreate(slot).instances.add(instanceId)
        return runtime
    }

    /** 注销实例；进程记录保留（[ProcessRuntime.isEmpty] 供调用方决定是否释放槽位）。 */
    @Synchronized
    fun detach(instanceId: String): InstanceRuntime? {
        val runtime = byInstance.remove(instanceId) ?: return null
        processes[runtime.slot]?.instances?.remove(instanceId)
        return runtime
    }

    @Synchronized
    fun byInstance(instanceId: String): InstanceRuntime? = byInstance[instanceId]

    /** 改实例状态（INSTALLED → RUNNING 等）；实例不存在时忽略。 */
    @Synchronized
    fun setState(instanceId: String, state: InstanceState) {
        byInstance[instanceId]?.state = state
    }

    @Synchronized
    fun processOf(slot: Int): ProcessRuntime? = processes[slot]

    /**
     * 原子领取：从 [candidates] 里取第一个未被任何实例占用的 stub 并登记。
     *
     * 选与标记在同一把锁内 —— 这是 `candidatesFor` + `markInUse` 两步竞态的收敛点（`§17.10` D-6）。
     *
     * @return 领到的 stub 类名；`null` = 池子空或实例未登记
     */
    @Synchronized
    fun claimStub(instanceId: String, candidates: List<String>): String? {
        val runtime = byInstance[instanceId] ?: return null
        val used = HashSet<String>()
        for (rt in byInstance.values) used.addAll(rt.stubs)
        val picked = candidates.firstOrNull { it !in used } ?: return null
        runtime.stubs.add(picked)
        return picked
    }

    @Synchronized
    fun releaseStub(instanceId: String, stubClassName: String) {
        byInstance[instanceId]?.stubs?.remove(stubClassName)
    }

    /** 该实例占用的全部 stub（按领取顺序）。 */
    @Synchronized
    fun stubsOfInstance(instanceId: String): List<String> =
        byInstance[instanceId]?.stubs?.toList() ?: emptyList()

    /** 记下该实例当前窗口的 taskId（P4-2：取代 `SlotLeaseRegistry.noteTaskId`）。 */
    @Synchronized
    fun noteTaskId(instanceId: String, taskId: Int) {
        byInstance[instanceId]?.taskId = taskId
    }

    /**
     * 按 stub 类名反查占用它的实例并释放（P4-2：取代 `SlotLeaseRegistry.releaseStub`）。
     *
     * @return 被释放的实例记录；null = 没有实例占用该 stub
     */
    @Synchronized
    fun releaseStubByClass(stubClassName: String): InstanceRuntime? {
        val runtime = byInstance.values.firstOrNull { stubClassName in it.stubs } ?: return null
        runtime.stubs.remove(stubClassName)
        return runtime
    }

    /** 全部实例，按 slot 升序（展示顺序稳定）。 */
    @Synchronized
    fun snapshot(): List<InstanceRuntime> = byInstance.values.sortedBy { it.slot }

    /** 当前有实例占用的 slot（升序）。 */
    @Synchronized
    fun occupiedSlots(): List<Int> =
        processes.values.filter { !it.isEmpty }.map { it.slot }.sorted()

    /** 清空（容器侧状态全丢时用；不触发任何归还）。 */
    @Synchronized
    fun clear() {
        byInstance.clear()
        processes.clear()
    }

    private fun processOfOrCreate(slot: Int): ProcessRuntime =
        processes.getOrPut(slot) { ProcessRuntime(slot, ":p$slot") }

    init {
        require(maxSlots > 0) { "maxSlots must be positive: $maxSlots" }
    }
}
