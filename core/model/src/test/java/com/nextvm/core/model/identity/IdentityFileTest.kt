package com.nextvm.core.model.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class IdentityFileTest {

    private fun identity(instanceId: String = "com.foo_1") = DeviceIdentity(
        instanceId = instanceId,
        packageName = "com.foo",
        fields = mapOf(
            DeviceIdentity.KEY_ANDROID_ID to IdentityField("0123456789abcdef", IdentitySources.DERIVE),
            DeviceIdentity.KEY_IMEI to IdentityField(null, IdentitySources.NULL)
        )
    )

    @Test
    fun writeThenReadRoundTrip() {
        val dir = Files.createTempDirectory("identity-test").toFile()
        val file = IdentityFile.fileOf(dir)
        assertTrue(IdentityFile.write(file, identity()))
        val read = IdentityFile.read(file)
        assertNotNull(read)
        assertEquals("com.foo_1", read!!.instanceId)
        assertEquals("0123456789abcdef", read.androidId)
        assertNull(read.imei)
        assertTrue(file.delete())
        dir.delete()
    }

    @Test
    fun decodeRejectsInvalidJsonAndWrongSchema() {
        assertNull(IdentityFile.decode("not-json"))
        assertNull(IdentityFile.decode("""{"schema":99,"instanceId":"x"}"""))
        assertNull(IdentityFile.decode("""{"schema":1,"instanceId":""}"""))
    }

    @Test
    fun readMissingFileReturnsNull() {
        val f = File(Files.createTempDirectory("identity-test").toFile(), "absent.json")
        assertNull(IdentityFile.read(f))
    }

    @Test
    fun withFieldAddsNewEntryAndIsValid() {
        val updated = identity().withField(DeviceIdentity.KEY_MODEL, "V2463A", IdentitySources.INHERIT)
        assertEquals("V2463A", updated.value(DeviceIdentity.KEY_MODEL))
        assertTrue(IdentityFile.isValid(updated))
        assertFalse(IdentityFile.isValid(updated.copy(instanceId = " ")))
    }
}
