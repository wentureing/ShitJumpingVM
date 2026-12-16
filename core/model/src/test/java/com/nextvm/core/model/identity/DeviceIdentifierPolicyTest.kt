package com.nextvm.core.model.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceIdentifierPolicyTest {

    @Test
    fun methodNameMapping() {
        assertEquals(DeviceIdentifierApi.IMEI, DeviceIdentifierApi.fromMethodName("getImeiForSlot"))
        assertEquals(DeviceIdentifierApi.IMEI, DeviceIdentifierApi.fromMethodName("getImei"))
        assertEquals(DeviceIdentifierApi.MEID, DeviceIdentifierApi.fromMethodName("getMeidForSlot"))
        assertEquals(DeviceIdentifierApi.DEVICE_ID, DeviceIdentifierApi.fromMethodName("getDeviceId"))
        assertEquals(DeviceIdentifierApi.DEVICE_ID, DeviceIdentifierApi.fromMethodName("getDeviceIdWithFeature"))
        assertEquals(DeviceIdentifierApi.SERIAL, DeviceIdentifierApi.fromMethodName("getSerial"))
        assertNull(DeviceIdentifierApi.fromMethodName("getLine1Number"))
    }

    @Test
    fun android10AndUpLocksDeviceIdentifiers() {
        assertFalse(DeviceIdentifierPolicy.isLockedApi(DeviceIdentifierApi.IMEI, 28))
        assertTrue(DeviceIdentifierPolicy.isLockedApi(DeviceIdentifierApi.IMEI, 29))
        assertTrue(DeviceIdentifierPolicy.isLockedApi(DeviceIdentifierApi.MEID, 35))
        assertTrue(DeviceIdentifierPolicy.isLockedApi(DeviceIdentifierApi.SERIAL, 29))
    }

    @Test
    fun nullModeThrowsSecurityExceptionWithMethodPrefixUidAndAospMessage() {
        val outcome = DeviceIdentifierPolicy.decide(
            DeviceIdentifierApi.IMEI,
            35,
            DeviceIdentifierPolicy.MODE_NULL,
            10334
        )
        assertTrue(outcome is IdentifierOutcome.Throws)
        val t = outcome as IdentifierOutcome.Throws
        assertEquals("SecurityException", t.type)
        assertEquals(
            "getImeiForSlot: The uid 10334 does not meet the requirements to access device identifiers.",
            t.message
        )
    }

    @Test
    fun methodPrefixesMatchRealDeviceGaia() {
        assertEquals(
            "getSerial: The uid 10334 does not meet the requirements to access device identifiers.",
            (DeviceIdentifierPolicy.decide(
                DeviceIdentifierApi.SERIAL, 35, DeviceIdentifierPolicy.MODE_NULL, 10334
            ) as IdentifierOutcome.Throws).message
        )
        assertEquals(
            "getMeidForSlot: The uid 10334 does not meet the requirements to access device identifiers.",
            (DeviceIdentifierPolicy.decide(
                DeviceIdentifierApi.MEID, 35, DeviceIdentifierPolicy.MODE_NULL, 10334
            ) as IdentifierOutcome.Throws).message
        )
        assertEquals(
            "getDeviceId: The uid 10334 does not meet the requirements to access device identifiers.",
            (DeviceIdentifierPolicy.decide(
                DeviceIdentifierApi.DEVICE_ID, 35, DeviceIdentifierPolicy.MODE_NULL, 10334
            ) as IdentifierOutcome.Throws).message
        )
    }

    @Test
    fun preAndroid10PassesThrough() {
        val outcome = DeviceIdentifierPolicy.decide(
            DeviceIdentifierApi.IMEI,
            28,
            DeviceIdentifierPolicy.MODE_NULL,
            1001
        )
        assertEquals(IdentifierOutcome.PassThrough, outcome)
    }

    @Test
    fun inheritModeReturnsConfiguredValueOrThrowsWhenMissing() {
        val withValue = DeviceIdentifierPolicy.decide(
            DeviceIdentifierApi.MEID, 35, DeviceIdentifierPolicy.MODE_INHERIT, 1, "8612345"
        )
        assertEquals(IdentifierOutcome.Value("8612345"), withValue)
        val missing = DeviceIdentifierPolicy.decide(
            DeviceIdentifierApi.MEID, 35, DeviceIdentifierPolicy.MODE_INHERIT, 1, null
        )
        assertTrue(missing is IdentifierOutcome.Throws)
        val empty = DeviceIdentifierPolicy.decide(
            DeviceIdentifierApi.DEVICE_ID, 35, DeviceIdentifierPolicy.MODE_DERIVE, 1, ""
        )
        assertTrue(empty is IdentifierOutcome.Throws)
    }
}
