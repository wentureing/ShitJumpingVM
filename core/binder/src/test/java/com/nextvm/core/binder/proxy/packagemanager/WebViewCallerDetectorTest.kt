package com.nextvm.core.binder.proxy.packagemanager

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WebViewCallerDetectorTest {

    private fun frame(cls: String, method: String = "run") =
        StackTraceElement(cls, method, "X.java", 1)

    @Test
    fun `build info stack is webview`() {
        assertTrue(
            WebViewCallerDetector.isWebViewStack(
                arrayOf(frame("com.deepseek.chat.App"), frame("org.chromium.base.BuildInfo", "getAll"))
            )
        )
    }

    @Test
    fun `build info deep in stack still counts`() {
        val frames = Array(20) { frame("com.example.App$it") }
        frames[15] = frame("org.chromium.base.BuildInfo", "getAll")
        assertTrue(WebViewCallerDetector.isWebViewStack(frames))
    }

    @Test
    fun `other chromium frames are not webview`() {
        assertFalse(
            WebViewCallerDetector.isWebViewStack(
                arrayOf(
                    frame("com.deepseek.chat.App"),
                    frame("org.chromium.content.browser.ChildProcessLauncherHelperImpl"),
                    frame("com.android.webview.chromium.M"),
                    frame("WV.db")
                )
            )
        )
    }

    @Test
    fun `plain app stack is not webview`() {
        assertFalse(
            WebViewCallerDetector.isWebViewStack(
                arrayOf(frame("com.deepseek.chat.App"), frame("android.app.Activity"))
            )
        )
    }
}
