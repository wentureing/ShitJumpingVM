package com.nextvm.core.virtualization.engine.orchestrate

import com.nextvm.core.model.VirtualIntentExtras

/**
 * 启动 stub 时要写进 Intent 的内容（纯数据，可 JVM 测）。
 *
 * 把"写哪些 extra、键是什么"从 `launchApp` 里抽出来固定住：
 * 这些键是 guest 侧与容器侧的**契约**，改错不会崩，只会静默拿不到 instance。
 * 镜像文档：`docs/代码镜像/core/virtualization/engine/LaunchIntentSpec.md`
 */
data class LaunchIntentSpec(
    val targetPackage: String,
    val targetActivity: String,
    val instanceId: String,
    val apkPath: String,
    val processSlot: Int,
    val stubClass: String,
) {

    /** extras 的键值对（唯一来源；`build` 只负责填进 Intent）。 */
    fun extras(): Map<String, Any> = mapOf(
        VirtualIntentExtras.TARGET_PACKAGE to targetPackage,
        VirtualIntentExtras.TARGET_ACTIVITY to targetActivity,
        VirtualIntentExtras.INSTANCE_ID to instanceId,
        VirtualIntentExtras.APK_PATH to apkPath,
        VirtualIntentExtras.PROCESS_SLOT to processSlot,
    )

    /** 自检：stub 类名与实例 id 缺一不可（构造出空值等于启动必然失败）。 */
    fun isValid(): Boolean =
        stubClass.isNotBlank() && instanceId.isNotBlank() && targetPackage.isNotBlank()
}
