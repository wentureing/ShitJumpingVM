package com.nextvm.core.virtualization.process

/**
 * 一条会话租约：实例 ↔ slot ↔ stub（+ 首次绑定的系统 taskId）。
 *
 * 镜像文档：`docs/代码镜像/core/virtualization/process/SlotLeaseRegistry.md`
 */
data class SlotLease(
    val slot: Int,
    val instanceId: String,
    val stubClassName: String,
    val acquiredAtMs: Long,
    val taskId: Int = 0,
)

/**
 * 一个 stub 类的占用记录。
 *
 * stub 占用是 **1:N**：同一实例"长按新开"多次各占一个 stub 类，
 * 而 [SlotLease] 只有 1 条（按 instanceId 幂等）。缺这张表时，
 * 除最后一个以外的 stub 没有任何结构指向，无法按 stub 归还。
 *
 * 镜像文档：`docs/代码镜像/core/virtualization/process/SlotLeaseRegistry.md`
 */
data class StubLease(
    val stubClassName: String,
    val slot: Int,
    val instanceId: String,
    val acquiredAtMs: Long,
)

/**
 * 租约表：容器主进程内存态，是"哪个实例占着哪个 slot / 哪个 stub"的唯一事实源。
 *
 * 两张索引并存：`instanceId → 1 条会话租约`（会话复用语义）与
 * `stubClassName → 占用记录`（1:N，供按 stub 归还）。线程安全（方法级 synchronized）。
 */
class SlotLeaseRegistry {

    private val leasesByInstance = LinkedHashMap<String, SlotLease>()
    private val leasesBySlot = LinkedHashMap<Int, SlotLease>()
    private val leasesByStub = LinkedHashMap<String, StubLease>()

    /**
     * 登记一次会话。同实例重复调用返回既有租约（幂等，不覆盖 slot/stub）。
     *
     * **stub 索引每次都登记**：幂等返回会话租约不代表本次没借新 stub。
     * 同一 slot 若已被别的实例占用，**不覆盖** slot 索引 —— 冲突交给 reconcile 判定。
     */
    @Synchronized
    fun acquire(
        slot: Int,
        instanceId: String,
        stubClassName: String,
        nowMs: Long = System.currentTimeMillis(),
    ): SlotLease {
        leasesByStub.putIfAbsent(
            stubClassName,
            StubLease(stubClassName, slot, instanceId, nowMs),
        )
        leasesByInstance[instanceId]?.let { return it }
        val lease = SlotLease(slot, instanceId, stubClassName, nowMs)
        leasesByInstance[instanceId] = lease
        if (leasesBySlot[slot] == null) leasesBySlot[slot] = lease
        return lease
    }

    @Synchronized
    fun byInstance(instanceId: String): SlotLease? = leasesByInstance[instanceId]

    @Synchronized
    fun bySlot(slot: Int): SlotLease? = leasesBySlot[slot]

    /** 按 stub 类名查占用。 */
    @Synchronized
    fun byStub(stubClassName: String): StubLease? = leasesByStub[stubClassName]

    /** 该实例占用的全部 stub（按获取时间升序）。 */
    @Synchronized
    fun stubsOfInstance(instanceId: String): List<StubLease> =
        leasesByStub.values.filter { it.instanceId == instanceId }.sortedBy { it.acquiredAtMs }

    /** 全部租约，按 slot 升序（UI 展示顺序稳定）。 */
    @Synchronized
    fun all(): List<SlotLease> =
        leasesByInstance.values.sortedWith(compareBy<SlotLease>({ it.slot }, { it.acquiredAtMs }))

    /** 首次拿到系统 taskId 时回填（幂等；只影响展示与"切前台"）。 */
    @Synchronized
    fun noteTaskId(instanceId: String, taskId: Int): SlotLease? {
        val old = leasesByInstance[instanceId] ?: return null
        if (old.taskId == taskId) return old
        val updated = old.copy(taskId = taskId)
        leasesByInstance[instanceId] = updated
        if (leasesBySlot[old.slot]?.instanceId == instanceId) leasesBySlot[old.slot] = updated
        return updated
    }

    /**
     * 归还单个 stub 的占用记录（不碰会话租约）。
     *
     * 调用方必须同时作废对应租约，否则租约会指向一个可能被别的会话借走的 stub 类
     * ⇒ 两个会话共用同一 `taskAffinity` ⇒ AMS 折叠进同一个 task。
     */
    @Synchronized
    fun releaseStub(stubClassName: String): StubLease? = leasesByStub.remove(stubClassName)

    /** 释放一个实例的租约（幂等）及其占用的全部 stub；返回被释放的会话租约。 */
    @Synchronized
    fun release(instanceId: String): SlotLease? {
        val lease = leasesByInstance.remove(instanceId) ?: return null
        if (leasesBySlot[lease.slot]?.instanceId == instanceId) leasesBySlot.remove(lease.slot)
        leasesByStub.values.removeAll { it.instanceId == instanceId }
        return lease
    }

    /** 清空（容器侧会话全丢时用；不触发任何归还）。 */
    @Synchronized
    fun clear() {
        leasesByInstance.clear()
        leasesBySlot.clear()
        leasesByStub.clear()
    }
}
