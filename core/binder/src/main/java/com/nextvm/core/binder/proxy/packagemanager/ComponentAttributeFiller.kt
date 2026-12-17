package com.nextvm.core.binder.proxy.packagemanager

/**
 * 组件属性补齐骨架（2026-12-17，D5 剩余）：用系统归档解析（GET_ACTIVITIES）或
 * ApkManifestExtractor 给虚拟 ActivityInfo 补 exported / theme 等（探针: 容器 false/0x0，Gaia true/0x103022e）。
 * 骨架：占位，未接线。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/ComponentAttributeFiller.md
 */
object ComponentAttributeFiller {

    /** TODO(2026-12-17): 补 exported / theme；当前占位返回 false（未实现）。 */
    fun fillActivityAttributes(
        apkPath: String,
        activities: Array<android.content.pm.ActivityInfo>?,
    ): Boolean = false
}
