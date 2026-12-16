package com.nextvm.core.binder.proxy.identity

import com.nextvm.core.binder.proxy.SystemServiceProxyManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test
import java.lang.reflect.Method

/**
 * 固定 `TelephonyManagerProxyHandler` 的虚拟/非虚拟分派与异常兜底：
 * 非虚拟转发原实现；虚拟调用的固定返回值（SIM_READY/GSM）与安全默认值。
 */
class TelephonyManagerProxyHandlerTest {

    interface FakeTelephony {
        fun getImeiForSlot(slot: Int, packageName: String): String?
        fun getSimStateForSlotIndex(slot: Int): Int
        fun getPhoneType(): Int
        fun getNetworkType(): Int
        fun getSimSerialNumber(): String
        fun getLine1Number(): String
    }

    class FakeImpl : FakeTelephony {
        var simStateThrows: Throwable? = null
        var networkTypeThrows: Throwable? = null
        var simSerialThrows: Throwable? = null

        override fun getImeiForSlot(slot: Int, packageName: String): String =
            "orig-imei-$slot-$packageName"

        override fun getLine1Number(): String = "orig-line1"

        override fun getSimStateForSlotIndex(slot: Int): Int {
            simStateThrows?.let { throw it }
            return 7
        }

        override fun getPhoneType(): Int = 2

        override fun getNetworkType(): Int {
            networkTypeThrows?.let { throw it }
            return 13
        }

        override fun getSimSerialNumber(): String {
            simSerialThrows?.let { throw it }
            return "orig-sim-serial"
        }
    }

    private fun handlerOf(impl: FakeImpl, mgr: SystemServiceProxyManager) =
        TelephonyManagerProxyHandler(impl, mgr)

    private fun method(name: String, vararg params: Class<*>): Method =
        FakeTelephony::class.java.getMethod(name, *params)

    @Test
    fun `non virtual call forwards to original`() {
        val h = handlerOf(FakeImpl(), SystemServiceProxyManager())
        val m = method("getImeiForSlot", Int::class.javaPrimitiveType!!, String::class.java)
        assertEquals("orig-imei-0-com.other", h.invoke(Any(), m, arrayOf(0, "com.other")))
    }

    @Test
    fun `virtual call returns sim state ready`() {
        val impl = FakeImpl().apply { simStateThrows = SecurityException("denied") }
        val mgr = SystemServiceProxyManager()
        mgr.registerVirtualApp("mark.via", "mark.via_1", 0)
        val h = handlerOf(impl, mgr)
        val m = method("getSimStateForSlotIndex", Int::class.javaPrimitiveType!!)
        assertEquals(5, h.invoke(Any(), m, arrayOf("mark.via")))
    }

    @Test
    fun `virtual call returns gsm phone type`() {
        val mgr = SystemServiceProxyManager()
        mgr.registerProcessPid(-1, "mark.via_1")
        val h = handlerOf(FakeImpl(), mgr)
        assertEquals(1, h.invoke(Any(), method("getPhoneType"), null))
    }

    @Test
    fun `virtual network type forwards to original`() {
        val mgr = SystemServiceProxyManager()
        mgr.registerProcessPid(-1, "mark.via_1")
        val h = handlerOf(FakeImpl(), mgr)
        assertEquals(13, h.invoke(Any(), method("getNetworkType"), null))
    }

    @Test
    fun `security exception propagates to caller`() {
        val impl = FakeImpl().apply {
            simStateThrows = SecurityException("denied")
            networkTypeThrows = SecurityException("denied")
        }
        val h = handlerOf(impl, SystemServiceProxyManager())
        val m = method("getSimStateForSlotIndex", Int::class.javaPrimitiveType!!)
        try {
            h.invoke(Any(), m, arrayOf(0))
            fail("expected SecurityException")
        } catch (e: SecurityException) {
            assertEquals("denied", e.message)
        }
        try {
            h.invoke(Any(), method("getNetworkType"), null)
            fail("expected SecurityException")
        } catch (e: SecurityException) {
            assertEquals("denied", e.message)
        }
    }

    @Test
    fun `virtual getLine1Number without guest context returns empty`() {
        val mgr = SystemServiceProxyManager()
        mgr.registerProcessPid(-1, "mark.via_1")
        val h = handlerOf(FakeImpl(), mgr)
        assertEquals("", h.invoke(Any(), method("getLine1Number"), null))
    }

    @Test
    fun `other exception falls back to null for unlisted method`() {
        val impl = FakeImpl().apply { simSerialThrows = IllegalStateException("boom") }
        val h = handlerOf(impl, SystemServiceProxyManager())
        assertNull(h.invoke(Any(), method("getSimSerialNumber"), null))
    }
}
