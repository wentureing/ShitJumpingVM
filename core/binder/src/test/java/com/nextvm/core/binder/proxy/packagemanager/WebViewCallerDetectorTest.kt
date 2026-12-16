package com.nextvm.core.binder.proxy.packagemanager

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WebViewCallerDetectorTest {

    private fun frame(cls: String, method: String = "run") =
        StackTraceElement(cls, method, "X.java", 1)

    @Test
    fun `chromium stack is webview`() {
        assertTrue(
            WebViewCallerDetector.isWebViewStack(
                arrayOf(frame("com.deepseek.chat.App"), frame("org.chromium.base.BuildInfo", "getAll"))
            )
        )
        assertTrue(WebViewCallerDetector.isWebViewStack(arrayOf(frame("com.android.webview.chromium.M"))))
        assertTrue(WebViewCallerDetector.isWebViewStack(arrayOf(frame("com.android.org.chromium.foo.Bar"))))
        assertTrue(WebViewCallerDetector.isWebViewStack(arrayOf(frame("com.google.android.webview.Foo"))))
    }

    @Test
    fun `plain app stack is not webview`() {
        assertFalse(
            WebViewCallerDetector.isWebViewStack(
                arrayOf(frame("com.deepseek.chat.App"), frame("android.app.Activity"))
            )
        )
    }

    @Test
    fun `only top frames count`() {
        val frames = Array(12) { frame("com.example.App$it") }
        assertFalse(WebViewCallerDetector.isWebViewStack(frames))
        val deep = Array(12) { frame("com.example.App$it") }
        deep[10] = frame("org.chromium.base.BuildInfo", "getAll")
        assertFalse(WebViewCallerDetector.isWebViewStack(deep))
        val near = Array(12) { frame("com.example.App$it") }
        near[2] = frame("org.chromium.base.BuildInfo", "getAll")
        assertTrue(WebViewCallerDetector.isWebViewStack(near))
    }
}
