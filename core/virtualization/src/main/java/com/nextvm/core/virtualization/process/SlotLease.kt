package com.nextvm.core.virtualization.process

/**
 * 一条会话租约视图：实例 ↔ slot ↔ stub（+ 首次绑定的系统 taskId）。
 *
 * P4-2 起不再有独立的租约表 —— 本类只是 `InstanceRuntimeRegistry` 的**只读投影**
 * （由 `SlotStateFacade.leases()` / `leaseOf()` 生成），供 `LaunchPlanner` /
 * `SlotReconciler` 使用既有签名。
 *
 * 镜像文档：`docs/代码镜像/core/virtualization/process/SlotLease.md`
 */
data class SlotLease(
    val slot: Int,
    val instanceId: String,
    val stubClassName: String,
    val acquiredAtMs: Long,
    val taskId: Int = 0,
)
