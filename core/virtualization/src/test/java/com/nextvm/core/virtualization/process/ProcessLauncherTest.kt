package com.nextvm.core.virtualization.process

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * `ProcessLauncher` 契约的语义铆钉（P1-2，纯 JVM）。
 *
 * 这里用一个**测试内假实现**验证契约本身该有的行为（句柄语义 / 停止粒度 / 幂等），
 * 真实实现在 Phase 3（P3-3）才接线；本测试不依赖 Android。
 *
 * 说明：docs/代码镜像/core/virtualization/process/ProcessLauncher.md
 */
class ProcessLauncherTest {

    /** 测试内假实现：只维护 instanceId -> handle，语义对齐契约。 */
    private class FakeLauncher(val registry: InstanceRuntimeRegistry) : ProcessLauncher {
        private val handles = LinkedHashMap<String, LaunchHandle>()

        override fun start(request: LaunchRequest): LaunchHandle? {
            val existing = handles[request.instanceId]
            if (existing != null && !request.forceNewSession) return existing
            val slot = registry.attach(request.instanceId, request.packageName, 0).slot
            // forceNewSession 模拟"借新 stub、开新窗口"：stub 名不同 ⇒ 句柄不同
            val stubIndex = if (request.forceNewSession) 1 else 0
            val handle = LaunchHandle(request.instanceId, slot, "P${slot}\$Standard0$stubIndex")
            handles[request.instanceId] = handle
            return handle
        }

        override fun stop(handle: LaunchHandle, scope: StopScope): Boolean {
            val current = handles[handle.instanceId] ?: return false
            when (scope) {
                StopScope.WINDOW -> return true // 只关窗口，句柄仍有效
                StopScope.INSTANCE, StopScope.SLOT -> {
                    handles.remove(handle.instanceId)
                    registry.detach(handle.instanceId)
                }
            }
            return current == handle
        }

        override fun handleOf(instanceId: String): LaunchHandle? = handles[instanceId]
    }

    private lateinit var registry: InstanceRuntimeRegistry
    private lateinit var launcher: FakeLauncher

    @Before
    fun setUp() {
        registry = InstanceRuntimeRegistry(maxSlots = 10)
        launcher = FakeLauncher(registry)
    }

    @Test
    fun `L1 start 返回句柄 非 forceNew 时复用同一句柄`() {
        val request = LaunchRequest("inst-a", "mark.via")
        val first = launcher.start(request)
        val again = launcher.start(request)

        assertNotNull(first)
        assertEquals(first, again) // 复用
        assertEquals("inst-a", first?.instanceId)
    }

    @Test
    fun `L2 forceNewSession 时产生新句柄`() {
        val first = launcher.start(LaunchRequest("inst-a", "mark.via"))
        val second = launcher.start(LaunchRequest("inst-a", "mark.via", forceNewSession = true))

        assertNotNull(second)
        // 新会话借新 stub ⇒ 句柄不同（data class 的 equals 比较字段，stubClass 必须不同）
        assertNotEquals(first, second)
        assertNotEquals(first?.stubClass, second?.stubClass)
    }

    @Test
    fun `L3 stop WINDOW 保留句柄 stop INSTANCE 清句柄`() {
        val handle = launcher.start(LaunchRequest("inst-a", "mark.via"))!!

        assertTrue(launcher.stop(handle, StopScope.WINDOW))
        assertNotNull(launcher.handleOf("inst-a"))     // 窗口关了，句柄还活着

        assertTrue(launcher.stop(handle, StopScope.INSTANCE))
        assertNull(launcher.handleOf("inst-a"))
        assertNull(registry.byInstance("inst-a"))
    }

    @Test
    fun `L4 stop 未知句柄返回 false（幂等）`() {
        val stale = LaunchHandle("inst-x", 0, "P0\$Standard00")
        assertFalse(launcher.stop(stale, StopScope.INSTANCE))
    }

    @Test
    fun `L5 句柄的 slot 与 registry 一致`() {
        val handle = launcher.start(LaunchRequest("inst-a", "mark.via"))!!
        assertEquals(registry.byInstance("inst-a")?.slot, handle.slot)
    }
}
