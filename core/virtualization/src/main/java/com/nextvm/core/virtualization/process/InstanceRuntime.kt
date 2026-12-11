package com.nextvm.core.virtualization.process

/**
 * 一个 guest 实例的运行时状态（唯一真相）。
 *
 * 镜像文档：`docs/代码镜像/core/virtualization/process/InstanceRuntime.md`
 */
data class InstanceRuntime(
    val instanceId: String,
    val packageName: String,
    val slot: Int,
    var state: InstanceState = InstanceState.INSTALLED,
    val stubs: MutableSet<String> = LinkedHashSet(),
    var taskId: Int = 0,
    /** 首次 attach 的时间（M3-3 起作为租约视图的排序键，替代旧的 `SlotLease.acquiredAtMs`）。 */
    val attachedAtMs: Long = 0L,
)

/** 实例状态机：INSTALLED → LAUNCHED → RUNNING → STOPPED。 */
enum class InstanceState {
    INSTALLED,
    LAUNCHED,
    RUNNING,
    STOPPED,
}
