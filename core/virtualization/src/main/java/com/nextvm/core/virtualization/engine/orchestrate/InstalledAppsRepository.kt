package com.nextvm.core.virtualization.engine.orchestrate

import com.nextvm.core.model.VirtualApp
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * 已安装实例的状态持有与查询（P2-3 块 1）。
 *
 * 镜像文档：`docs/代码镜像/core/virtualization/engine/InstalledAppsRepository.md`
 */
class InstalledAppsRepository {

    private val _apps = MutableStateFlow<List<VirtualApp>>(emptyList())

    /** UI 订阅入口（原 `VirtualEngine.installedApps` 转发到这里）。 */
    val apps: StateFlow<List<VirtualApp>> = _apps.asStateFlow()

    fun list(): List<VirtualApp> = _apps.value

    fun findApp(instanceId: String): VirtualApp? =
        _apps.value.firstOrNull { it.instanceId == instanceId }

    fun findAppByPackage(packageName: String): VirtualApp? =
        _apps.value.firstOrNull { it.packageName == packageName }

    // 注：`findAppByClassLoader` 依赖门面的 `classLoaders` 映射（ClassLoader → instanceId），
    // 不是 `VirtualApp` 的字段，因此留在 VirtualEngine，不搬进本仓库。

    /** 就地替换某实例（找不到就忽略）。返回是否命中。 */
    fun update(instanceId: String, transform: (VirtualApp) -> VirtualApp): Boolean {
        val current = _apps.value.toMutableList()
        val index = current.indexOfFirst { it.instanceId == instanceId }
        if (index < 0) return false
        current[index] = transform(current[index])
        _apps.value = current
        return true
    }

    /** 新增或按 instanceId 覆盖。 */
    fun upsert(app: VirtualApp) {
        val current = _apps.value.toMutableList()
        val index = current.indexOfFirst { it.instanceId == app.instanceId }
        if (index >= 0) current[index] = app else current.add(app)
        _apps.value = current
    }

    /** 按 instanceId 移除。返回是否命中。 */
    fun remove(instanceId: String): Boolean {
        val current = _apps.value.toMutableList()
        val removed = current.removeAll { it.instanceId == instanceId }
        if (removed) _apps.value = current
        return removed
    }

    /** 整体替换（`loadInstalledApps` 扫描完成后一次性发布）。 */
    fun replaceAll(list: List<VirtualApp>) {
        _apps.value = list
    }
}
