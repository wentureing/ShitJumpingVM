package com.nextvm.core.model

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * `NotifPolicy` 的纯逻辑铆钉：三级优先级的解析与查询。
 *
 * 说明：`docs/代码镜像/core/model/NotifPolicy.md`
 */
class NotifPolicyTest {

    private lateinit var dir: File

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("notifpolicy").toFile()
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    /** 首次 load 会生成模板文件；**只写注释与服务清单，不把内置默认落盘**。 */
    @Test
    fun `load generates template without pinning builtin defaults`() {
        NotifPolicy.load(dir)
        val f = File(dir, NotifPolicy.FILE_NAME)
        assertTrue("模板文件应被创建", f.exists())
        val text = f.readText()
        assertTrue(text.contains("[全局]"))
        // 服务清单与内置默认只出现在注释里，不作为生效值
        assertTrue(text.contains("可配服务"))
        assertTrue(text.contains("内置默认"))
        // 落盘后查询仍应回落 builtin（不是 global）
        assertEquals("builtin", NotifPolicy.modeWithSource("com.example.a").second)
    }

    /** 未做任何配置时，通知走 builtin（forward）。 */
    @Test
    fun `default notification mode is forward from builtin`() {
        NotifPolicy.load(dir)
        val (mode, source) = NotifPolicy.modeWithSource("com.example.a")
        assertEquals(NotifPolicy.MODE_FORWARD, mode)
        assertEquals("builtin", source)
        assertTrue(NotifPolicy.shouldForward("com.example.a"))
    }

    /** 全局改成 block 后，所有未单独配置的包都受影响。 */
    @Test
    fun `global block affects unconfigured package`() {
        NotifPolicy.load(dir)
        assertTrue(NotifPolicy.setGlobal(NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_BLOCK))
        val (mode, source) = NotifPolicy.modeWithSource("com.example.a")
        assertEquals(NotifPolicy.MODE_BLOCK, mode)
        assertEquals("global", source)
        assertFalse(NotifPolicy.shouldForward("com.example.a"))
    }

    /** 应用单独的优先级高于全局。 */
    @Test
    fun `per-app overrides global`() {
        NotifPolicy.load(dir)
        NotifPolicy.setGlobal(NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_BLOCK)
        NotifPolicy.setPerApp("com.example.keep", NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_FORWARD)
        val (mode, source) = NotifPolicy.modeWithSource("com.example.keep")
        assertEquals(NotifPolicy.MODE_FORWARD, mode)
        assertEquals("app", source)
        // 其它包仍受全局影响
        assertEquals(NotifPolicy.MODE_BLOCK, NotifPolicy.modeOf("com.example.other"))
    }

    /** 配置组：组内的包命中组策略，组外的包回落全局。 */
    @Test
    fun `group overrides global and wins over nothing else`() {
        NotifPolicy.load(dir)
        NotifPolicy.setGlobal(NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_FORWARD)
        NotifPolicy.setGroup(
            "工具",
            NotifPolicy.SERVICE_NOTIFICATION,
            NotifPolicy.MODE_BLOCK,
            listOf("com.tool.a", "com.tool.b"),
        )
        val (mode, source) = NotifPolicy.modeWithSource("com.tool.a")
        assertEquals(NotifPolicy.MODE_BLOCK, mode)
        assertEquals("group:工具", source)
        // 组外的包回落全局
        val (m2, s2) = NotifPolicy.modeWithSource("com.other")
        assertEquals(NotifPolicy.MODE_FORWARD, m2)
        assertEquals("global", s2)
    }

    /** 应用单独 > 配置组（同时命中时应用单独赢）。 */
    @Test
    fun `per-app beats group`() {
        NotifPolicy.load(dir)
        NotifPolicy.setGroup(
            "工具",
            NotifPolicy.SERVICE_NOTIFICATION,
            NotifPolicy.MODE_BLOCK,
            listOf("com.tool.a"),
        )
        NotifPolicy.setPerApp("com.tool.a", NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_FORWARD)
        val (mode, source) = NotifPolicy.modeWithSource("com.tool.a")
        assertEquals(NotifPolicy.MODE_FORWARD, mode)
        assertEquals("app", source)
    }

    /** 非法 mode 一律拒绝（返回 false，不改内存态）。 */
    @Test
    fun `invalid mode is rejected`() {
        NotifPolicy.load(dir)
        assertFalse(NotifPolicy.setPerApp("com.a", NotifPolicy.SERVICE_NOTIFICATION, "bogus"))
        assertFalse(NotifPolicy.setGlobal(NotifPolicy.SERVICE_NOTIFICATION, "internal"))
        assertEquals("builtin", NotifPolicy.modeWithSource("com.a").second)
    }

    /** 多个服务互不干扰（通知 block 不影响媒体的 forward）。 */
    @Test
    fun `services are independent`() {
        NotifPolicy.load(dir)
        NotifPolicy.setPerApp("com.a", NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_BLOCK)
        assertEquals(NotifPolicy.MODE_BLOCK, NotifPolicy.modeOf("com.a", NotifPolicy.SERVICE_NOTIFICATION))
        assertEquals(NotifPolicy.MODE_FORWARD, NotifPolicy.modeOf("com.a", NotifPolicy.SERVICE_MEDIA))
        assertEquals(NotifPolicy.MODE_BLOCK, NotifPolicy.modeOf("com.a", NotifPolicy.SERVICE_ACCESSIBILITY))
    }

    /** 持久化 + 重新 load 能读回同样的策略（模拟重启）。 */
    @Test
    fun `persist and reload round-trips`() {
        NotifPolicy.load(dir)
        NotifPolicy.setGlobal(NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_BLOCK)
        NotifPolicy.setPerApp("com.keep", NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_FORWARD)
        NotifPolicy.setGroup("社交", NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_FORWARD, listOf("com.s1"))

        NotifPolicy.load(dir)   // 模拟重启

        assertEquals(NotifPolicy.MODE_FORWARD, NotifPolicy.modeOf("com.keep"))
        assertEquals(NotifPolicy.MODE_FORWARD, NotifPolicy.modeOf("com.s1"))
        assertEquals(NotifPolicy.MODE_BLOCK, NotifPolicy.modeOf("com.other"))
    }

    /** clearPerApp 后回落到组/全局。 */
    @Test
    fun `clearPerApp falls back`() {
        NotifPolicy.load(dir)
        NotifPolicy.setGlobal(NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_BLOCK)
        NotifPolicy.setPerApp("com.a", NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_FORWARD)
        assertTrue(NotifPolicy.clearPerApp("com.a", NotifPolicy.SERVICE_NOTIFICATION))
        assertEquals("global", NotifPolicy.modeWithSource("com.a").second)
        assertEquals(NotifPolicy.MODE_BLOCK, NotifPolicy.modeOf("com.a"))
    }

    /** 快照里能区分"显式配置"与"内置默认"（后者只出现在注释里）。 */
    @Test
    fun `snapshot distinguishes explicit from builtin`() {
        NotifPolicy.load(dir)
        NotifPolicy.setPerApp("com.a", NotifPolicy.SERVICE_NOTIFICATION, NotifPolicy.MODE_BLOCK)
        val s = NotifPolicy.snapshot()
        assertTrue(s.contains("app:com.a"))
        assertTrue(s.contains("notification=block"))
        // 未显式配置的服务在快照里标 builtin:
        assertTrue(s.contains("builtin:"))
    }
}
