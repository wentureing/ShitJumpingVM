package com.nextvm.core.binder.proxy.packagemanager

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageVisibilityPolicyTest {

    @Test
    fun `container package name is hidden`() {
        assertTrue(PackageVisibilityPolicy.isContainerPackageName("com.nextvm.app"))
        assertTrue(PackageVisibilityPolicy.isContainerPackageName("com.nextvm.app:p1"))
        assertTrue(PackageVisibilityPolicy.isContainerPackageName("com.example.nextvm.client"))
        assertTrue(PackageVisibilityPolicy.isContainerPackageName("NEXTVM.app"))
    }

    @Test
    fun `ordinary packages are not treated as container`() {
        assertFalse(PackageVisibilityPolicy.isContainerPackageName("mark.via"))
        assertFalse(PackageVisibilityPolicy.isContainerPackageName("com.tencent.mm"))
        assertFalse(PackageVisibilityPolicy.isContainerPackageName("com.google.android.webview"))
        assertFalse(PackageVisibilityPolicy.isContainerPackageName("android"))
    }
}
