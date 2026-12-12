package com.nextvm.core.virtualization.orchestration

import com.nextvm.core.model.VirtualIntentExtras
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import com.nextvm.core.virtualization.orchestration.LaunchIntentSpec

/**
 * `LaunchIntentSpec` 的契约铆钉（P2-3 块 2-b，纯 JVM）。
 *
 * 固定的是**跨进程契约**：stub 启动时 guest 侧按这些键读 instance/slot/activity，
 * 键写错不会崩，只会静默拿不到实例。
 */
class LaunchIntentSpecTest {

    private fun spec() = LaunchIntentSpec(
        targetPackage = "mark.via",
        targetActivity = "mark.via.MainActivity",
        instanceId = "mark.via_1796634390407",
        apkPath = "/data/app/virtual/mark.via.apk",
        processSlot = 3,
        stubClass = "com.nextvm.app.stub.P3\$Standard00",
    )

    @Test
    fun `S1 extras 覆盖五个契约键`() {
        val extras = spec().extras()
        assertEquals(
            setOf(
                VirtualIntentExtras.TARGET_PACKAGE,
                VirtualIntentExtras.TARGET_ACTIVITY,
                VirtualIntentExtras.INSTANCE_ID,
                VirtualIntentExtras.APK_PATH,
                VirtualIntentExtras.PROCESS_SLOT,
            ),
            extras.keys,
        )
    }

    @Test
    fun `S2 extras 的值与 spec 字段一致`() {
        val s = spec()
        val extras = s.extras()
        assertEquals("mark.via", extras[VirtualIntentExtras.TARGET_PACKAGE])
        assertEquals("mark.via.MainActivity", extras[VirtualIntentExtras.TARGET_ACTIVITY])
        assertEquals("mark.via_1796634390407", extras[VirtualIntentExtras.INSTANCE_ID])
        assertEquals("/data/app/virtual/mark.via.apk", extras[VirtualIntentExtras.APK_PATH])
        assertEquals(3, extras[VirtualIntentExtras.PROCESS_SLOT])
    }

    @Test
    fun `S3 isValid 拒绝空 stub 或空 instance`() {
        assertTrue(spec().isValid())
        assertFalse(spec().copy(stubClass = "").isValid())
        assertFalse(spec().copy(instanceId = " ").isValid())
        assertFalse(spec().copy(targetPackage = "").isValid())
    }

    @Test
    fun `S4 slot 是 Int 而不是 String`() {
        // 键类型错了 guest 侧 getIntExtra 会拿默认值 0 ⇒ 实例被算到 slot 0
        assertTrue(spec().extras()[VirtualIntentExtras.PROCESS_SLOT] is Int)
    }
}
