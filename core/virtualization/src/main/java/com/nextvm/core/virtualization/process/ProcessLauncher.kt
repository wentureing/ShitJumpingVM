package com.nextvm.core.virtualization.process

/**
 * 未接线（P1 契约层，Phase 3 接入）。
 *
 * 外部拿到的启动句柄：**只当 token 传回**，不读 [slot]（slot 是内部实现细节）。
 * 镜像文档：`docs/代码镜像/core/virtualization/process/ProcessLauncher.md`
 */
data class LaunchHandle(
    val instanceId: String,
    val slot: Int,
    val stubClass: String,
    val taskId: Int = 0,
)

/** 停止的粒度：对应现有 L1/L2/L3 三层语义。 */
enum class StopScope {
    /** 只关窗口（task），进程留着 —— 等价 `closeWindow` / `closeWindowsOfInstance`。 */
    WINDOW,

    /** 停实例：清窗口 + 杀进程 + 释放租约/stub —— 等价 `stopApp`。 */
    INSTANCE,

    /** 停整个 slot（可能多实例共享）—— 等价 `closeSlot`。 */
    SLOT,
}

/** 启动请求（外部语义）：不含 slot / stub / 租约，这些由 launcher 内部决定。 */
data class LaunchRequest(
    val instanceId: String,
    val packageName: String,
    val activityName: String? = null,
    val forceNewSession: Boolean = false,
    val launchMode: String = "standard",
)

/**
 * 未接线（P1 契约层，Phase 3 接入）。
 *
 * start/stop 的唯一入口：外部只拿 [LaunchHandle]，不接触 `SlotTable` / `StubRegistry` / 租约。
 */
interface ProcessLauncher {

    /** 启动；返回句柄，失败返回 null（不抛）。 */
    fun start(request: LaunchRequest): LaunchHandle?

    /** 按句柄停止；未知句柄返回 false（幂等）。 */
    fun stop(handle: LaunchHandle, scope: StopScope = StopScope.INSTANCE): Boolean

    /** 该实例当前是否有活句柄（查询，无副作用）。 */
    fun handleOf(instanceId: String): LaunchHandle?
}
