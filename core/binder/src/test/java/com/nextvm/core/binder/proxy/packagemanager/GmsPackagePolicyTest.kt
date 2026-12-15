package com.nextvm.core.binder.proxy.packagemanager

import android.accounts.Account
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.os.IBinder
import com.nextvm.core.model.GmsServiceRouter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** GMS 特例回复策略（S4b，等价搬迁自 PackageManagerProxy 的 GMS 分支）。 */
class GmsPackagePolicyTest {

    private class FakeRouter(
        private val gms: Set<String>,
        private val synthesized: PackageInfo? = null,
    ) : GmsServiceRouter {
        override fun isGmsServiceIntent(intent: Intent): Boolean = false
        override fun routeGmsBindIntent(
            intent: Intent,
            instanceId: String,
            guestPackageName: String,
        ): IBinder? = null
        override fun interceptAuthIntent(intent: Intent, instanceId: String): Intent? = null
        override fun isGmsPackage(packageName: String): Boolean = packageName in gms
        override fun synthesizeGmsPackageInfo(packageName: String): PackageInfo? = synthesized
        override fun getVirtualGoogleAccounts(instanceId: String): List<Account>? = null
    }

    private val gmsPkg = "com.google.android.gms"

    private fun synthesizedInfo(): PackageInfo = PackageInfo().apply {
        packageName = gmsPkg
        versionName = "24.0.0"
        applicationInfo = ApplicationInfo().apply { packageName = gmsPkg }
    }

    @Test
    fun `no router means nothing is gms`() {
        val p = GmsPackagePolicy()
        assertFalse(p.isGmsPackage(gmsPkg))
        assertNull(p.packageInfoForGuest(gmsPkg) { error("must not call original") })
        assertNull(p.packageInfoForHost(gmsPkg) { error("must not call original") })
        assertNull(p.applicationInfo(gmsPkg))
    }

    @Test
    fun `guest package info prefers real result over synthesis`() {
        val p = GmsPackagePolicy()
        p.attach(FakeRouter(setOf(gmsPkg), synthesizedInfo()))
        val real = PackageInfo().apply { versionName = "real" }
        assertEquals("real", p.packageInfoForGuest(gmsPkg) { real }?.versionName)
    }

    @Test
    fun `guest package info synthesizes when real is missing`() {
        val p = GmsPackagePolicy()
        p.attach(FakeRouter(setOf(gmsPkg), synthesizedInfo()))
        assertEquals("24.0.0", p.packageInfoForGuest(gmsPkg) { null }?.versionName)
    }

    @Test
    fun `guest package info returns null when real throws and synthesis missing`() {
        val p = GmsPackagePolicy()
        p.attach(FakeRouter(setOf(gmsPkg), null))
        assertNull(p.packageInfoForGuest(gmsPkg) { throw IllegalStateException("boom") })
    }

    @Test
    fun `host package info skips original for non gms package`() {
        val p = GmsPackagePolicy()
        p.attach(FakeRouter(setOf(gmsPkg), synthesizedInfo()))
        var called = false
        assertNull(p.packageInfoForHost("com.example.app") { called = true; null })
        assertFalse(called)
    }

    @Test
    fun `host package info passes real gms result through`() {
        val p = GmsPackagePolicy()
        p.attach(FakeRouter(setOf(gmsPkg), synthesizedInfo()))
        val real = PackageInfo().apply { versionName = "real" }
        assertEquals("real", p.packageInfoForHost(gmsPkg) { real }?.versionName)
    }

    @Test
    fun `host package info synthesizes when real gms result is missing`() {
        val p = GmsPackagePolicy()
        p.attach(FakeRouter(setOf(gmsPkg), synthesizedInfo()))
        assertEquals("24.0.0", p.packageInfoForHost(gmsPkg) { null }?.versionName)
    }

    @Test
    fun `application info returns synthesized application info for gms`() {
        val p = GmsPackagePolicy()
        p.attach(FakeRouter(setOf(gmsPkg), synthesizedInfo()))
        assertEquals(gmsPkg, p.applicationInfo(gmsPkg)?.packageName)
        assertNull(p.applicationInfo("com.example.app"))
    }

    @Test
    fun `is gms package mirrors router`() {
        val p = GmsPackagePolicy()
        p.attach(FakeRouter(setOf(gmsPkg), synthesizedInfo()))
        assertTrue(p.isGmsPackage(gmsPkg))
        assertFalse(p.isGmsPackage("com.example.app"))
        assertFalse(p.isGmsPackage(null))
    }
}
