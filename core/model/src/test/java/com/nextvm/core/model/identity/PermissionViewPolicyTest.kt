package com.nextvm.core.model.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PermissionViewPolicyTest {

    private fun decide(
        permission: String = "android.permission.READ_PHONE_STATE",
        declared: Boolean = true,
        used: Boolean = true,
        hostGranted: Boolean = false,
        systemDefined: Boolean = true,
        global: PermissionPolicyConfig = PermissionPolicyConfig(),
        guest: GuestPermissionConfig = GuestPermissionConfig()
    ) = PermissionViewPolicy.decide(
        permission, declared, used, hostGranted, systemDefined, global, guest
    )

    @Test
    fun autoGrantNeedsDeclaredAndUsedAndSystemDefined() {
        val d = decide()
        assertTrue(d.granted)
        assertEquals("auto-grant", d.source)

        val notDeclared = decide(declared = false)
        assertFalse(notDeclared.granted)
        assertEquals("not-declared", notDeclared.source)

        val notUsed = decide(used = false)
        assertFalse(notUsed.granted)
        assertEquals("not-used", notUsed.source)

        val unknown = decide(systemDefined = false)
        assertFalse(unknown.granted)
        assertEquals("unknown-permission", unknown.source)
    }

    @Test
    fun unknownPermissionCanBeConfiguredToFollowDeclaredAndUsed() {
        val g = PermissionPolicyConfig(unknownPermission = UnknownPermissionModes.REQUESTED)
        assertTrue(decide(systemDefined = false, global = g).granted)
        assertFalse(decide(systemDefined = false, used = false, global = g).granted)
        assertFalse(decide(systemDefined = false, declared = false, global = g).granted)
    }

    @Test
    fun explicitListsOverrideMode() {
        val g = PermissionPolicyConfig(grant = setOf("p"))
        assertTrue(decide(permission = "p", declared = false, used = false, global = g).granted)
        assertEquals(
            "global-grant",
            decide(permission = "p", declared = false, used = false, global = g).source
        )

        val guestDeny = GuestPermissionConfig(deny = setOf("p"))
        assertFalse(decide(permission = "p", global = g, guest = guestDeny).granted)
        assertEquals("guest-deny", decide(permission = "p", global = g, guest = guestDeny).source)

        val guestGrant = GuestPermissionConfig(grant = setOf("q"))
        assertTrue(decide(permission = "q", declared = false, used = false, guest = guestGrant).granted)
        assertEquals(
            "guest-grant",
            decide(permission = "q", declared = false, used = false, guest = guestGrant).source
        )
    }

    @Test
    fun hostModeNeedsDeclaredUsedAndHostGranted() {
        val g = PermissionPolicyConfig(defaultMode = PermissionModes.HOST)
        assertTrue(decide(hostGranted = true, global = g).granted)
        assertEquals("host", decide(hostGranted = true, global = g).source)
        assertFalse(decide(hostGranted = false, global = g).granted)
        assertEquals("host-denied", decide(hostGranted = false, global = g).source)
        assertFalse(decide(used = false, hostGranted = true, global = g).granted)
        assertFalse(decide(declared = false, hostGranted = true, global = g).granted)
    }

    @Test
    fun guestModeOverridesGlobalDefaultMode() {
        val guest = GuestPermissionConfig(mode = PermissionModes.HOST)
        assertFalse(decide(hostGranted = false, guest = guest).granted)
        assertTrue(decide(used = true, hostGranted = true, guest = guest).granted)
    }
}
