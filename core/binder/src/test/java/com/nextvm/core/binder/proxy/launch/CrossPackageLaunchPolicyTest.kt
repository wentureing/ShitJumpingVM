package com.nextvm.core.binder.proxy.launch

import org.junit.Assert.assertEquals
import org.junit.Test

/** 跨包启动门（S3）的纯逻辑铆钉：规则表见设计文档 §2.2。 */
class CrossPackageLaunchPolicyTest {

    private val host = "com.nextvm.app"

    @Test
    fun `no target package passes`() {
        assertEquals(
            CrossPackageLaunchAction.PASS,
            CrossPackageLaunchPolicy.decide(null, host, true, false)
        )
        assertEquals(
            CrossPackageLaunchAction.PASS,
            CrossPackageLaunchPolicy.decide("", host, true, false)
        )
    }

    @Test
    fun `host own package passes`() {
        assertEquals(
            CrossPackageLaunchAction.PASS,
            CrossPackageLaunchPolicy.decide(host, host, true, false)
        )
    }

    @Test
    fun `non host user installed package passes`() {
        assertEquals(
            CrossPackageLaunchAction.PASS,
            CrossPackageLaunchPolicy.decide("com.android.settings", host, false, false)
        )
    }

    @Test
    fun `host user installed package whitelisted passes`() {
        assertEquals(
            CrossPackageLaunchAction.PASS,
            CrossPackageLaunchPolicy.decide("com.tencent.mm", host, true, true)
        )
    }

    @Test
    fun `host user installed package not whitelisted is denied as not found`() {
        assertEquals(
            CrossPackageLaunchAction.DENY_NOT_FOUND,
            CrossPackageLaunchPolicy.decide("mark.via", host, true, false)
        )
    }
}
