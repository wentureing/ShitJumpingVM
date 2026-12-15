package com.nextvm.core.binder.proxy.packagemanager

import org.junit.Assert.assertEquals
import org.junit.Test

/** PmTrace 格式铆钉（S4a，等价搬迁自 PackageManagerProxy.tracePmCall）。 */
class PmTracerTest {

    private fun record(block: (PmTracer, MutableList<String>) -> Unit): List<String> {
        val lines = ArrayList<String>()
        val tracer = PmTracer(sink = { lines.add(it) })
        block(tracer, lines)
        return lines
    }

    @Test
    fun `enter line prints method string arg and flags`() {
        val lines = record { t, _ -> t.enter("getPackageInfo", arrayOf("com.tencent.mm", 4194304L, 0)) }
        assertEquals(listOf(">> getPackageInfo str=com.tencent.mm flags=0x400000"), lines)
    }

    @Test
    fun `enter line marks webview package queries`() {
        val lines = record { t, _ -> t.enter("getPackageInfo", arrayOf("com.android.webview", 0L, 0)) }
        assertEquals(listOf("WV> >> getPackageInfo str=com.android.webview"), lines)
    }

    @Test
    fun `exit line summarizes result`() {
        val lines = record { t, _ -> t.exit("getPackageInfo", arrayOf("x", 0L, 0), 1, null) }
        assertEquals(listOf("<< getPackageInfo str=x -> int=1"), lines)
    }

    @Test
    fun `exit line with error prints bang`() {
        val lines = record { t, _ ->
            t.exit("getPackageInfo", arrayOf("x", 0L, 0), null, IllegalStateException("boom"))
        }
        assertEquals(listOf("<< getPackageInfo str=x -> !IllegalStateException: boom"), lines)
    }

    @Test
    fun `records stop after maxRecords`() {
        val lines = ArrayList<String>()
        val tracer = PmTracer(sink = { lines.add(it) }, maxRecords = 2)
        tracer.enter("a", null)
        tracer.exit("a", null, 1, null)
        tracer.enter("b", null)
        assertEquals(listOf(">> a", "<< a -> int=1"), lines)
    }

    @Test
    fun `sink failure never escapes`() {
        val tracer = PmTracer(sink = { throw RuntimeException("sink dead") })
        tracer.enter("a", null)
        tracer.exit("a", null, 1, null)
    }
}
