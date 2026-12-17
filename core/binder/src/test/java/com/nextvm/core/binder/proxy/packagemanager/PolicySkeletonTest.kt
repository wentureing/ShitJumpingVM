package com.nextvm.core.binder.proxy.packagemanager

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class PolicySkeletonTest {

    @Test
    fun `signing cache skeleton returns null`() {
        assertNull(PackageSigningCache.get("com.example_1"))
    }

    @Test
    fun `component filler skeleton returns false`() {
        assertFalse(ComponentAttributeFiller.fillActivityAttributes("/x.apk", null))
    }

    @Test
    fun `gids policy skeleton returns null`() {
        assertNull(PackageGidsPolicy.gidsFor(null))
    }

    @Test
    fun `webview data dir suffix skeleton returns null`() {
        assertNull(WebViewDataDirSuffixPolicy.syntheticDataDir("com.example"))
    }

    @Test
    fun `peer policy skeleton passes through`() {
        val peers = listOf("a", "b")
        assertEquals(peers, PeerProcessPolicy.filter(peers, "a"))
        assertEquals("nextvm-diag", PeerProcessPolicy.threadName("nextvm-diag"))
    }
}
