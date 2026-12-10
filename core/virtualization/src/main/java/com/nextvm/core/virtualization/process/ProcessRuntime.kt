package com.nextvm.core.virtualization.process

/**
 * 一个宿主进程位（`:pN`）的运行时：承载哪些实例（引用计数）。
 *
 * 镜像文档：`docs/代码镜像/core/virtualization/process/ProcessRuntime.md`
 */
data class ProcessRuntime(
    val slot: Int,
    val processName: String,
    val instances: MutableSet<String> = LinkedHashSet(),
) {
    /** 没有任何实例 ⇒ 可释放槽位（多实例共享进程的判据）。 */
    val isEmpty: Boolean get() = instances.isEmpty()
}
