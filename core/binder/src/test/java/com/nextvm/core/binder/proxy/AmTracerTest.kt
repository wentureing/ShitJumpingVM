package com.nextvm.core.binder.proxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** AmTrace 格式与每方法上限（2026-12-15）。 */
class AmTracerTest {

    @Test
    fun `enter prints method and string arg`() {
        val lines = ArrayList<String>()
        val t = AmTracer(sink = { lines.add(it) })
        t.enter("getHistoricalProcessExitReasons", arrayOf("com.deepseek.chat", 0, 5))
        assertEquals(listOf(">> getHistoricalProcessExitReasons str=com.deepseek.chat num=0 num=5"), lines)
    }

    @Test
    fun `exit summarizes result and error`() {
        val lines = ArrayList<String>()
        val t = AmTracer(sink = { lines.add(it) })
        t.enter("foo", null)
        t.exit("foo", null, 1, null)
        t.enter("bar", null)
        t.exit("bar", null, null, SecurityException("denied"))
        assertEquals(
            listOf(">> foo", "<< foo -> int=1", ">> bar", "<< bar -> !SecurityException: denied"),
            lines,
        )
    }

    @Test
    fun `per method cap stops printing but summary keeps counts`() {
        val lines = ArrayList<String>()
        val t = AmTracer(sink = { lines.add(it) }, perMethodMax = 2)
        repeat(5) { t.enter("m", null) }
        assertEquals(2, lines.size)
        assertTrue(t.summary().contains("m=5"))
    }
}
