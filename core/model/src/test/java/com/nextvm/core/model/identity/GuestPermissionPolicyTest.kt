package com.nextvm.core.model.identity

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GuestPermissionPolicyTest {

    @Test
    fun autoGrantGrantsOnlyRequested() {
        val granted = GuestPermissionPolicy.resolve(
            "android.permission.READ_PHONE_STATE",
            hostGranted = false,
            requestedByGuest = true,
            mode = GuestPermissionPolicy.MODE_AUTO_GRANT
        )
        assertTrue(granted.granted)
        assertTrue(granted.source == "auto-grant")

        val notRequested = GuestPermissionPolicy.resolve(
            "android.permission.ACCESS_WIFI_STATE",
            hostGranted = false,
            requestedByGuest = false,
            mode = GuestPermissionPolicy.MODE_AUTO_GRANT
        )
        assertFalse(notRequested.granted)
    }

    @Test
    fun hostModeRequiresBothHostAndGuestDeclaration() {
        assertTrue(
            GuestPermissionPolicy.resolve("p", hostGranted = true, requestedByGuest = true).granted
        )
        assertFalse(
            GuestPermissionPolicy.resolve("p", hostGranted = true, requestedByGuest = false).granted
        )
        assertFalse(
            GuestPermissionPolicy.resolve("p", hostGranted = false, requestedByGuest = true).granted
        )
    }

    @Test
    fun unknownModeFallsBackToHostAndMarksUnknown() {
        val v = GuestPermissionPolicy.resolve(
            "p", hostGranted = true, requestedByGuest = true, mode = "weird"
        )
        assertTrue(v.granted)
        assertTrue(v.source == "unknown")
    }
}
