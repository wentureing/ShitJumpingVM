package com.nextvm.core.binder.proxy.packagemanager

import com.nextvm.core.model.VirtualApp
import com.nextvm.core.systemserviceproxy.packagemanager.VirtualPackageManagerService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VirtualUidPolicyTest {

    private fun app(instanceId: String) = VirtualApp(
        packageName = "com.example.a",
        appName = "a",
        apkPath = "/data/a.apk",
        instanceId = instanceId
    )

    @Test
    fun `virtual uid is in app range and not container uid`() {
        val pm = VirtualPackageManagerService()
        val uid = pm.virtualUid(app("com.example.a_1000"), containerUid = 10417)
        assertTrue(uid in 10000..19999)
        assertNotEquals(10417, uid)
    }

    @Test
    fun `virtual uid is stable for same instance`() {
        val pm = VirtualPackageManagerService()
        assertEquals(
            pm.virtualUid(app("com.example.a_1000"), 10417),
            pm.virtualUid(app("com.example.a_1000"), 10417)
        )
    }

    @Test
    fun `different instances get different virtual uids`() {
        val pm = VirtualPackageManagerService()
        assertNotEquals(
            pm.virtualUid(app("com.example.a_1000"), 10417),
            pm.virtualUid(app("com.example.a_2000"), 10417)
        )
    }
}
