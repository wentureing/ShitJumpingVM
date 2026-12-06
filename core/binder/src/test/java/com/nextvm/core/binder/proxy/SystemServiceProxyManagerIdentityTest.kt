package com.nextvm.core.binder.proxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * 固定「自进程身份判定」在**非 Android 环境**下的行为。
 *
 * 背景：`pidToInstance` / `virtualPackages` 这两张表在运行时**可能是空的**
 * （`registerProcessPid` / `registerVirtualApp` 无调用者），所以
 * [SystemServiceProxyManager.isVirtualPackage] / [SystemServiceProxyManager.currentGuestPackage]
 * 必须在"查表查不到 + 拿不到进程名"时**安全降级**，而不是抛异常或误判为 true。
 *
 * 纯 JVM 环境里 `android.app.Application` 不在 classpath，`getProcessName()`
 * 会抛 `NoClassDefFoundError`；[SystemServiceProxyManager.currentProcessName]
 * 用 `runCatching` 捕获 `Throwable`，因此这里能验证降级路径。
 */
class SystemServiceProxyManagerIdentityTest {

    /** 拿不到进程名时必须返回 null，而不是抛异常。 */
    @Test
    fun `currentGuestPackage degrades to null without android runtime`() {
        val mgr = SystemServiceProxyManager()
        assertNull(mgr.currentGuestPackage())
    }

    /** 表空 + 无进程名 ⇒ 任何包名都不算虚拟包（不能误判 true）。 */
    @Test
    fun `isVirtualPackage is false for any name when tables are empty`() {
        val mgr = SystemServiceProxyManager()
        assertFalse(mgr.isVirtualPackage("mark.via"))
        assertFalse(mgr.isVirtualPackage("com.nextvm.app"))
        assertFalse(mgr.isVirtualPackage(""))
    }

    /** 未注册的 pid 返回 null（`pidToInstance` 为空）。 */
    @Test
    fun `getInstanceForPid is null for unregistered pid`() {
        val mgr = SystemServiceProxyManager()
        // 用一个几乎不可能等于 myPid() 的值，避开 android.os.Process 依赖
        assertNull(mgr.getInstanceForPid(999_999))
    }

    /** `rewriteSelfPackage` 在拿不到 self 时原样返回（不把任意串改写成宿主）。 */
    @Test
    fun `rewriteSelfPackage leaves non-self strings untouched`() {
        val mgr = SystemServiceProxyManager()
        assertEquals("mark.via", mgr.rewriteSelfPackage("mark.via"))
        assertNull(mgr.rewriteSelfPackage(null))
    }

    /** 注册后再判：`virtualPackages` 这条路径本身是通的（只证明表逻辑，不依赖进程名）。 */
    @Test
    fun `registered package is virtual`() {
        val mgr = SystemServiceProxyManager()
        mgr.registerVirtualApp(
            packageName = "mark.via",
            instanceId = "mark.via_1",
            processSlot = 0
        )
        assertFalse(mgr.isVirtualPackage("other.pkg"))
        // registerVirtualApp 之后该包名必须被认出来（这也是 v112 注释所说"表从未被填"的反向证明）
        assert(mgr.isVirtualPackage("mark.via"))
    }
}
