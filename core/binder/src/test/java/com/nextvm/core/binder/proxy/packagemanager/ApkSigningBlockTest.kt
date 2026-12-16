package com.nextvm.core.binder.proxy.packagemanager

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ApkSigningBlockTest {

    @Test
    fun `parses v2 signing block certificates`() {
        val cert = byteArrayOf(0x30, 0x01, 0x02, 0x03)
        val file = File.createTempFile("apk-sig-", ".apk")
        try {
            file.writeBytes(buildApkWithV2(cert))
            val certs = ApkSigningBlock.certificates(file)
            assertEquals(1, certs.size)
            assertArrayEquals(cert, certs[0])
        } finally {
            file.delete()
        }
    }

    @Test
    fun `returns empty when no signing block`() {
        val file = File.createTempFile("apk-plain-", ".apk")
        try {
            file.writeBytes(ByteArray(64) + eocd(cdOffset = 64))
            assertTrue(ApkSigningBlock.certificates(file).isEmpty())
        } finally {
            file.delete()
        }
    }

    @Test
    fun `returns empty for missing file`() {
        val f = File(System.getProperty("java.io.tmpdir"), "definitely-not-a-real-apk-$$.apk")
        assertTrue(ApkSigningBlock.certificates(f).isEmpty())
    }

    private fun u16(v: Int): ByteArray = byteArrayOf(v.toByte(), (v ushr 8).toByte())

    private fun u32(v: Int): ByteArray =
        byteArrayOf(v.toByte(), (v ushr 8).toByte(), (v ushr 16).toByte(), (v ushr 24).toByte())

    private fun u64(v: Long): ByteArray = u32(v.toInt()) + u32((v ushr 32).toInt())

    private fun lp(payload: ByteArray): ByteArray = u32(payload.size) + payload

    private fun eocd(cdOffset: Int, cdSize: Int = 0): ByteArray =
        u32(0x06054b50) + u16(0) + u16(0) + u16(0) + u16(0) + u32(cdSize) + u32(cdOffset) + u16(0)

    private fun buildApkWithV2(cert: ByteArray): ByteArray {
        val signedData = lp(ByteArray(0)) + lp(lp(cert)) + lp(ByteArray(0))
        val signer = lp(signedData) + lp(ByteArray(0)) + lp(ByteArray(0))
        val v2Value = lp(lp(signer))
        val pair = u64((4 + v2Value.size).toLong()) + u32(0x7109871a) + v2Value
        val size = pair.size + 8 + 16
        val block = u64(size.toLong()) + pair + u64(size.toLong()) +
            "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
        return block + eocd(cdOffset = block.size)
    }
}
