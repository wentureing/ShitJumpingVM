package com.nextvm.core.binder.proxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `proxyDefaultFor` 的纯逻辑铆钉：代理"答不出"时的默认返回值。
 *
 * 固定的是 [docs/设计/设计-系统服务代理的欺骗策略.md] §4 的规则：
 * **primitive 绝不返回 null**（否则 AIDL 调用方拆箱 NPE 杀进程，yespdf 实测）；
 * "登记/发布"类方法答 true（骗过 guest 不重试），"查询/判定"类答 false。
 */
class ProxyDefaultForTest {

    // ---------------- boolean：登记/发布类 -> true ----------------

    @Test
    fun `boolean for set prefix is true`() {
        assertEquals(true, proxyDefaultFor(java.lang.Boolean.TYPE, "setDynamicShortcuts"))
        assertEquals(true, proxyDefaultFor(java.lang.Boolean.TYPE, "setWallpaper"))
        assertEquals(true, proxyDefaultFor(java.lang.Boolean.TYPE, "setVolumeTo"))
    }

    @Test
    fun `boolean for add prefix is true`() {
        assertEquals(true, proxyDefaultFor(java.lang.Boolean.TYPE, "addDynamicShortcuts"))
        assertEquals(true, proxyDefaultFor(java.lang.Boolean.TYPE, "addClient"))
    }

    @Test
    fun `boolean for update send register post put remove cancel request prefixes is true`() {
        for (name in listOf(
            "updateShortcuts", "sendAccessibilityEvent", "registerCallback",
            "postNotification", "putFoo", "removeClient", "cancelNotification", "requestSomething",
        )) {
            assertEquals("$name 应为 true", true, proxyDefaultFor(java.lang.Boolean.TYPE, name))
        }
    }

    // ---------------- boolean：查询/判定类 -> false ----------------

    @Test
    fun `boolean for query prefixes is false`() {
        for (name in listOf(
            "isWallpaperSupported", "isSetWallpaperAllowed", "isAdminActive",
            "isGlobalPriorityActive", "isTouchExplorationEnabled", "hasGrantedPolicy",
            "getDynamicShortcuts", "canSomething", "shouldSomething",
        )) {
            assertEquals("$name 应为 false", false, proxyDefaultFor(java.lang.Boolean.TYPE, name))
        }
    }

    @Test
    fun `boolean never returns null`() {
        // 无论方法名如何，boolean 返回类型都必须是非 null 的 Boolean
        for (name in listOf("", "x", "setA", "isB", "zzz")) {
            assertTrue("$name 不应返回 null", proxyDefaultFor(java.lang.Boolean.TYPE, name) != null)
        }
    }

    // ---------------- 其它 primitive -> 0 ----------------

    @Test
    fun `int returns zero`() {
        assertEquals(0, proxyDefaultFor(java.lang.Integer.TYPE, "getWallpaperIdForUser"))
        assertEquals(0, proxyDefaultFor(java.lang.Integer.TYPE, "anyName"))
    }

    @Test
    fun `long returns zero`() {
        assertEquals(0L, proxyDefaultFor(java.lang.Long.TYPE, "anyName"))
    }

    @Test
    fun `float double short byte char return zero`() {
        assertEquals(0f, proxyDefaultFor(java.lang.Float.TYPE, "anyName"))
        assertEquals(0.0, proxyDefaultFor(java.lang.Double.TYPE, "anyName"))
        assertEquals(0.toShort(), proxyDefaultFor(java.lang.Short.TYPE, "anyName"))
        assertEquals(0.toByte(), proxyDefaultFor(java.lang.Byte.TYPE, "anyName"))
        assertEquals(0.toChar(), proxyDefaultFor(java.lang.Character.TYPE, "anyName"))
    }

    @Test
    fun `all primitive types return non-null`() {
        val primitives = listOf(
            java.lang.Boolean.TYPE, java.lang.Integer.TYPE, java.lang.Long.TYPE,
            java.lang.Float.TYPE, java.lang.Double.TYPE, java.lang.Short.TYPE,
            java.lang.Byte.TYPE, java.lang.Character.TYPE,
        )
        for (t in primitives) {
            assertTrue("${t.simpleName} 不应返回 null", proxyDefaultFor(t, "x") != null)
        }
    }

    // ---------------- 对象 / void -> null ----------------

    @Test
    fun `object return type is null`() {
        // 只用纯 JVM 类型：JVM 单测没有 android.* 运行时
        assertNull(proxyDefaultFor(String::class.java, "getWallpaper"))
        assertNull(proxyDefaultFor(List::class.java, "getInstalledAccessibilityServiceList"))
        assertNull(proxyDefaultFor(java.io.File::class.java, "asBinder"))
    }

    @Test
    fun `void return type is null`() {
        assertNull(proxyDefaultFor(Void.TYPE, "dispatchMediaKeyEvent"))
    }

    // ---------------- 前缀优先级：int 不因 set 前缀变 true ----------------

    @Test
    fun `set prefix does not turn int into true`() {
        // setVolumeTo 返回 int，必须是 0 而不是 Boolean
        val v = proxyDefaultFor(java.lang.Integer.TYPE, "setVolumeTo")
        assertEquals(0, v)
        assertTrue("必须是 Integer 不是 Boolean", v is Int)
    }
}
