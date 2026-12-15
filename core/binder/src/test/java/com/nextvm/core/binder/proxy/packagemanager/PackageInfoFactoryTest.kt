package com.nextvm.core.binder.proxy.packagemanager

import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import org.junit.Assert.assertEquals
import org.junit.Test

/** 虚拟包 activity 主题选择的纯逻辑铆钉（S4c，等价搬迁自 getActivityTheme）。 */
class PackageInfoFactoryTest {

    private fun activity(name: String, theme: Int): ActivityInfo =
        ActivityInfo().apply {
            this.name = name
            this.theme = theme
        }

    @Test
    fun `null package info has theme zero`() {
        assertEquals(0, PackageInfoFactory.selectActivityTheme(null, "A"))
    }

    @Test
    fun `activity theme wins over application theme`() {
        val pi = PackageInfo().apply {
            activities = arrayOf(activity("A", 7))
            applicationInfo = ApplicationInfo().apply { theme = 3 }
        }
        assertEquals(7, PackageInfoFactory.selectActivityTheme(pi, "A"))
    }

    @Test
    fun `activity with zero theme falls back to application theme`() {
        val pi = PackageInfo().apply {
            activities = arrayOf(activity("A", 0))
            applicationInfo = ApplicationInfo().apply { theme = 3 }
        }
        assertEquals(3, PackageInfoFactory.selectActivityTheme(pi, "A"))
    }

    @Test
    fun `missing activity falls back to application theme`() {
        val pi = PackageInfo().apply {
            activities = arrayOf(activity("B", 7))
            applicationInfo = ApplicationInfo().apply { theme = 3 }
        }
        assertEquals(3, PackageInfoFactory.selectActivityTheme(pi, "A"))
    }

    @Test
    fun `missing application info yields zero`() {
        val pi = PackageInfo().apply {
            activities = arrayOf(activity("A", 0))
            applicationInfo = null
        }
        assertEquals(0, PackageInfoFactory.selectActivityTheme(pi, "A"))
    }
}
