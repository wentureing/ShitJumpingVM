package com.nextvm.core.virtualization.process

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * `InstanceRuntimeRegistry` 的行为铆钉（R 系列）。
 *
 * 说明：docs/代码镜像/core/virtualization/process/InstanceRuntimeRegistry.md
 */
class InstanceRuntimeRegistryTest {

    private lateinit var registry: InstanceRuntimeRegistry
    private val stubs = (0 until 5).map { "com.nextvm.app.stub.P0\$Standard%02d".format(it) }

    @Before
    fun setUp() {
        registry = InstanceRuntimeRegistry(maxSlots = 10)
    }

    @Test
    fun `R1 attach 幂等 同实例不重复占槽`() {
        val first = registry.attach("inst-a", "mark.via", 0)
        val again = registry.attach("inst-a", "mark.via", 3)

        assertEquals(first, again)
        assertEquals(0, again.slot)
        assertEquals(1, registry.snapshot().size)
        assertEquals(1, registry.processOf(0)?.instances?.size)
        assertNull(registry.processOf(3))
    }

    @Test
    fun `R2 detach 后实例消失 进程记录保留但为空`() {
        registry.attach("inst-a", "mark.via", 2)
        val detached = registry.detach("inst-a")

        assertNotNull(detached)
        assertEquals(2, detached?.slot)
        assertNull(registry.byInstance("inst-a"))
        val process = registry.processOf(2)
        assertNotNull(process)
        assertTrue(process!!.isEmpty)
        assertTrue(registry.occupiedSlots().isEmpty())
    }

    @Test
    fun `R3 claimStub 连续领取不重复 池空返回 null`() {
        registry.attach("inst-a", "mark.via", 0)

        val one = registry.claimStub("inst-a", stubs)
        val two = registry.claimStub("inst-a", stubs)

        assertEquals(stubs[0], one)
        assertEquals(stubs[1], two)
        assertEquals(2, registry.stubsOfInstance("inst-a").size)

        // 把剩余三个也领掉，再领就应返回 null
        repeat(3) { registry.claimStub("inst-a", stubs) }
        assertNull(registry.claimStub("inst-a", stubs))
    }

    @Test
    fun `R4 releaseStub 后可被再次领取`() {
        registry.attach("inst-a", "mark.via", 0)
        val one = registry.claimStub("inst-a", stubs)!!
        registry.releaseStub("inst-a", one)

        assertTrue(registry.stubsOfInstance("inst-a").isEmpty())
        assertEquals(one, registry.claimStub("inst-a", stubs))
    }

    @Test
    fun `R5 claimStub 并发 同一 stub 不会被两人拿到`() {
        registry.attach("inst-a", "mark.via", 0)
        registry.attach("inst-b", "mark.via", 1)
        val wide = (0 until 10).map { "com.nextvm.app.stub.P0\$Standard%02d".format(it) }

        val got = java.util.Collections.synchronizedList(mutableListOf<String?>())
        val start = java.util.concurrent.CountDownLatch(1)
        val threads = (0 until 3).map { idx ->
            Thread {
                start.await()
                val instance = if (idx % 2 == 0) "inst-a" else "inst-b"
                repeat(3) { got.add(registry.claimStub(instance, wide)) }
            }
        }
        threads.forEach { it.start() }
        start.countDown()
        threads.forEach { it.join() }

        assertEquals(9, got.size)
        assertFalse(got.contains(null))
        assertEquals(9, got.toSet().size)
    }

    @Test
    fun `R6 occupiedSlots 只列有实例的槽`() {
        registry.attach("inst-a", "mark.via", 0)
        registry.attach("inst-b", "com.sandbox.probe", 2)

        assertEquals(listOf(0, 2), registry.occupiedSlots())

        registry.detach("inst-a")
        assertEquals(listOf(2), registry.occupiedSlots())
    }
}
