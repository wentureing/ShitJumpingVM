package com.nextvm.core.binder.proxy.packagemanager

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WebViewCallerDetectorTest {

    private fun frame(cls: String, method: String = "run") =
        StackTraceElement(cls, method, "X.java", 1)

    private fun pmFrame() = frame("android.app.ApplicationPackageManager", "getPackageInfo")

    @Test
    fun `build info right after app pm is webview`() {
        assertTrue(
            WebViewCallerDetector.isWebViewStack(
                arrayOf(
                    frame("com.nextvm.core.binder.proxy.PackageManagerProxy", "invoke"),
                    pmFrame(),
                    frame("org.chromium.base.BuildInfo", "getAll")
                )
            )
        )
    }

    @Test
    fun `framework frames between app pm and build info are skipped`() {
        assertTrue(
            WebViewCallerDetector.isWebViewStack(
                arrayOf(
                    pmFrame(),
                    frame("android.content.ContextWrapper", "getPackageInfo"),
                    frame("java.lang.reflect.Method", "invoke"),
                    frame("org.chromium.base.BuildInfo", "getAll")
                )
            )
        )
    }

    @Test
    fun `app code calling app pm is not webview`() {
        assertFalse(
            WebViewCallerDetector.isWebViewStack(
                arrayOf(
                    pmFrame(),
                    frame("com.sandbox.probe.identity.SelfPkgInfoStep", "run"),
                    frame("org.chromium.base.BuildInfo", "getAll")
                )
            )
        )
    }

    @Test
    fun `stack without app pm frame is not webview`() {
        assertFalse(
            WebViewCallerDetector.isWebViewStack(
                arrayOf(
                    frame("com.deepseek.chat.App", "onCreate"),
                    frame("org.chromium.base.BuildInfo", "getAll")
                )
            )
        )
    }
}
