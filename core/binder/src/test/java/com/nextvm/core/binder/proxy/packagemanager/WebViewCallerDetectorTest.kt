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
    fun `webview threads are detected`() {
        assertTrue(WebViewCallerDetector.isWebViewThread("Chrome_ProcessLauncherThread"))
        assertTrue(WebViewCallerDetector.isWebViewThread("chromium-cache"))
        assertFalse(WebViewCallerDetector.isWebViewThread("main"))
        assertFalse(WebViewCallerDetector.isWebViewThread("Binder:1234_1"))
    }
}
