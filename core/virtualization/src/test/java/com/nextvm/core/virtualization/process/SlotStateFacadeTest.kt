package com.nextvm.core.virtualization.process

import com.nextvm.core.virtualization.process.InstanceState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * `SlotStateFacade` 的契约铆钉（R7–R9，P1 契约层）。
 *
 * 说明：docs/代码镜像/core/virtualization/process/SlotStateFacade.md
 */
class SlotStateFacadeTest {

    private lateinit var registry: InstanceRuntimeRegistry
    private lateinit var facade: SlotStateFacade
    private val events = mutableListOf<String>()

    @Before
    fun setUp() {
        registry = InstanceRuntimeRegistry(maxSlots = 10)
        events.clear()
        facade = SlotStateFacade(registry) { events.add(it) }
    }

    @Test
    fun `R7 leases 合并去重 registry 优先 旧租约兜底`() {
        // P4-2：leases() 只把"启动过"（RUNNING）的实例当运行租约；INSTALLED 会被过滤（D9 的修法）
        facade.attachState("inst-a", "mark.via", 0, "P0\$Standard00", "launch", InstanceState.RUNNING)
        // 旧租约：A 是同实例（旧 slot=3，应被 registry 的 0 覆盖）、B 只在旧租约里
        val legacy = listOf(
            SlotLease(3, "inst-a", "P3\$Standard00", 100L),
            SlotLease(5, "inst-b", "P5\$Standard00", 200L),
        )

        val merged = facade.leases(legacy)

        assertEquals(2, merged.size)
        assertEquals(0, merged.first { it.instanceId == "inst-a" }.slot)   // registry 优先
        assertEquals(5, merged.first { it.instanceId == "inst-b" }.slot)   // 旧租约兜底
        assertEquals(1, facade.legacyOnlyCount(legacy))                    // B 是 legacy-only
    }

    @Test
    fun `R8 records 是 registry 与额外 id 的并集`() {
        facade.attachState("inst-a", "mark.via", 0, null, "launch")
        val names = mapOf("inst-a" to "mark.via", "inst-b" to "com.sandbox.probe")

        val records = facade.records(listOf("inst-b", "inst-x"), names::get)

        assertEquals(2, records.size) // inst-x 查不到包名 → 丢弃
        assertEquals(setOf("inst-a", "inst-b"), records.map { it.instanceId }.toSet())
    }

    @Test
    fun `R9 attachState 在 slot 变化时自愈重建并打 reattach`() {
        facade.attachState("inst-a", "mark.via", 0, "P0\$Standard00", "launch")
        val again = facade.attachState("inst-a", "mark.via", 2, "P2\$Standard00", "drop-lease")

        assertEquals(2, again.slot)
        assertEquals(2, registry.byInstance("inst-a")?.slot)
        assertTrue("应打 state-reattach", events.any { it.contains("state-reattach") })
        // 幂等：同 slot 再 attach 不应再打 reattach
        val before = events.count { it.contains("state-reattach") }
        facade.attachState("inst-a", "mark.via", 2, null, "launch")
        assertEquals(before, events.count { it.contains("state-reattach") })
    }

    @Test
    fun `R10 detachSlot 只注销该 slot 的实例`() {
        facade.attachState("inst-a", "mark.via", 0, null, "launch")
        facade.attachState("inst-b", "com.sandbox.probe", 2, null, "launch")

        val n = facade.detachSlot(2)

        assertEquals(1, n)
        assertEquals(1, facade.registrySize())
        assertNull(registry.byInstance("inst-b"))
        assertEquals(0, registry.byInstance("inst-a")?.slot)
    }

    // ---- P3-1：registry 取代 runningApps 后新增的查询（R11–R13） ----

    @Test
    fun `R11 isAttached 与 runningSlots 反映同一份事实`() {
        facade.attachState("inst-a", "mark.via", 0, null, "launch")
        facade.attachState("inst-b", "com.sandbox.probe", 3, null, "launch")

        assertTrue(facade.isAttached("inst-a"))
        assertTrue(!facade.isAttached("inst-x"))
        assertEquals(mapOf("inst-a" to 0, "inst-b" to 3), facade.runningSlots())

        facade.detachState("inst-a", "stop")
        assertTrue(!facade.isAttached("inst-a"))
        assertEquals(mapOf("inst-b" to 3), facade.runningSlots())
    }

    @Test
    fun `R12 hasInstanceInSlot 是 stub 归还的守卫判据`() {
        facade.attachState("inst-b", "com.sandbox.probe", 3, null, "launch")

        assertTrue(facade.hasInstanceInSlot(3))
        assertTrue(!facade.hasInstanceInSlot(0)) // 旧 runningApps.values.none { it == slot }

        facade.detachState("inst-b", "stop")
        assertTrue(!facade.hasInstanceInSlot(3))
    }

    @Test
    fun `R13 instanceInSlot 反查（多实例同 slot 时返回第一个）`() {
        facade.attachState("inst-a", "mark.via", 0, null, "launch")
        assertEquals("inst-a", facade.instanceInSlot(0))
        assertNull(facade.instanceInSlot(9))
    }

    // ---- P3-1b：租约读切到 registry ----

    @Test
    fun `R14 leaseOf registry 优先 旧租约兜底`() {
        facade.attachState("inst-a", "mark.via", 0, "P0\$Standard00", "launch", InstanceState.RUNNING)
        val legacy = listOf(
            SlotLease(3, "inst-a", "P3\$Standard00", 100L), // 旧 slot=3，应被 registry 的 0 覆盖
            SlotLease(5, "inst-b", "P5\$Standard00", 200L), // registry 没有 ⇒ 兜底返回
        )

        assertEquals(0, facade.leaseOf("inst-a", legacy)?.slot)
        assertEquals("P0\$Standard00", facade.leaseOf("inst-a", legacy)?.stubClassName)
        assertEquals(5, facade.leaseOf("inst-b", legacy)?.slot)
        assertNull(facade.leaseOf("inst-x", legacy))
    }

    @Test
    fun `R15 INSTALLED 的实例不出现在 leases（D9 的修法）`() {
        // 安装（allocateSlot）只 attach 不置 RUNNING => leases() 必须过滤掉它，
        // 否则容器启动时 reconcile 会把"已安装未启动"判成 STALE 并 SIGKILL。
        facade.attachState("inst-installed", "mark.via", 0, null, "allocate")
        assertTrue(facade.leases(emptyList()).isEmpty())
        assertTrue(facade.leaseOf("inst-installed", emptyList()) == null)

        // 启动后（RUNNING）才出现在租约视图里
        facade.attachState("inst-installed", "mark.via", 0, "P0\$Standard00", "launch", InstanceState.RUNNING)
        assertEquals(1, facade.leases(emptyList()).size)
    }
}