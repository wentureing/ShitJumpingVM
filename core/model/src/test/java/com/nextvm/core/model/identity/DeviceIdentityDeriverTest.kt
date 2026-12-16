package com.nextvm.core.model.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceIdentityDeriverTest {

    @Test
    fun androidIdIs16HexAndStable() {
        val a = DeviceIdentityDeriver.androidId("com.foo_1")
        val b = DeviceIdentityDeriver.androidId("com.foo_1")
        assertEquals(a, b)
        assertEquals(16, a.length)
        assertTrue(a.matches(Regex("[0-9a-f]{16}")))
    }

    @Test
    fun differentInstancesDeriveDifferentValues() {
        assertNotEquals(
            DeviceIdentityDeriver.androidId("com.foo_1"),
            DeviceIdentityDeriver.androidId("com.foo_2")
        )
    }

    @Test
    fun luhnCheckDigitKnownVector() {
        assertEquals('3', DeviceIdentityDeriver.luhnCheckDigit("7992739871"))
    }

    @Test
    fun imeiIs15DigitsWithValidLuhn() {
        val imei = DeviceIdentityDeriver.imei("com.foo_1")
        assertEquals(15, imei.length)
        assertTrue(imei.all { it.isDigit() })
        val body = imei.take(14)
        assertEquals(DeviceIdentityDeriver.luhnCheckDigit(body), imei.last())
    }

    @Test
    fun imsiIs15DigitsWithMccMncPrefix() {
        val imsi = DeviceIdentityDeriver.imsi("com.foo_1", "460", "00")
        assertEquals(15, imsi.length)
        assertTrue(imsi.startsWith("46000"))
        assertTrue(imsi.all { it.isDigit() })
    }

    @Test
    fun macIsLocallyAdministered() {
        val mac = DeviceIdentityDeriver.macAddress("com.foo_1")
        assertTrue(mac.matches(Regex("([0-9a-f]{2}:){5}[0-9a-f]{2}")))
        val first = mac.take(2).toInt(16)
        assertEquals(0x02, first and 0x02)
        assertEquals(0x00, first and 0x01)
    }

    @Test
    fun advertisingIdIsUuidLike() {
        val id = DeviceIdentityDeriver.advertisingId("com.foo_1")
        assertTrue(id.matches(Regex("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}")))
    }

    @Test
    fun serialAndPhoneShapes() {
        val serial = DeviceIdentityDeriver.serial("seed")
        assertEquals(16, serial.length)
        assertTrue(serial.matches(Regex("[0-9A-F]{16}")))
        assertTrue(DeviceIdentityDeriver.phone("com.foo_1").startsWith("+1"))
        assertEquals(20, DeviceIdentityDeriver.simSerial("com.foo_1").length)
        assertTrue(DeviceIdentityDeriver.simSerial("com.foo_1").startsWith("89"))
    }
}
