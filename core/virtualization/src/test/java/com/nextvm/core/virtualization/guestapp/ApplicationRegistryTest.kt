package com.nextvm.core.virtualization.guestapp

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `ApplicationRegistry` 的两个阶段判据（bind 复用 / 生命周期派发）的纯逻辑铆钉。
 *
 * 说明：docs/代码镜像/core/virtualization/guestapp/ApplicationRegistry.md
 */
class ApplicationRegistryTest {

    @Test
    fun `R1 TERMINATED 的记录不可复用 —— 同 instanceId 要重新 bind`() {
        assertFalse(ApplicationRegistry.isReusable(ApplicationState.TERMINATED))
    }

    @Test
    fun `R2 其余四个阶段都可复用 —— 已有 Application 不重建`() {
        // 固定既有行为：原实现是 `existing.state != TERMINATED`，CREATE/ATTACHED/
        // PROVIDERS_INSTALLED/RUNNING 都直接返回已有 Application。
        assertTrue(ApplicationRegistry.isReusable(ApplicationState.CREATED))
        assertTrue(ApplicationRegistry.isReusable(ApplicationState.ATTACHED))
        assertTrue(ApplicationRegistry.isReusable(ApplicationState.PROVIDERS_INSTALLED))
        assertTrue(ApplicationRegistry.isReusable(ApplicationState.RUNNING))
    }

    @Test
    fun `R3 只有 RUNNING 接生命周期回调`() {
        assertTrue(ApplicationRegistry.isRunning(ApplicationState.RUNNING))
    }

    @Test
    fun `R4 装配中途的实例不接配置与内存回调`() {
        // 固定既有行为：原三处派发都是 `if (record.state != RUNNING) return`。
        assertFalse(ApplicationRegistry.isRunning(ApplicationState.CREATED))
        assertFalse(ApplicationRegistry.isRunning(ApplicationState.ATTACHED))
        assertFalse(ApplicationRegistry.isRunning(ApplicationState.PROVIDERS_INSTALLED))
        assertFalse(ApplicationRegistry.isRunning(ApplicationState.TERMINATED))
    }
}
