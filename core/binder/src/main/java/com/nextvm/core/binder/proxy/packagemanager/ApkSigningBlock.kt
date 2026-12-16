package com.nextvm.core.binder.proxy.packagemanager

import java.io.File
import java.io.RandomAccessFile

/**
 * 从 APK Signing Block（v2 / v3）读取签名证书 DER（不依赖 PackageManager）。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/ApkSigningBlock.md
 */
internal object ApkSigningBlock {

    private val MAGIC = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
    private const val EOCD_SIG = 0x06054b50
    private const val BLOCK_ID_V2 = 0x7109871aL
    private const val BLOCK_ID_V3 = 0xf05368c0L
    private const val MAX_BLOCK_SIZE = 4 * 1024 * 1024L

    /** 返回 APK 的 v2/v3 签名证书 DER；无签名块或解析失败返回空列表。 */
    fun certificates(file: File): List<ByteArray> {
        return try {
            RandomAccessFile(file, "r").use { raf ->
                val len = raf.length()
                if (len < 32) return emptyList()
                val tailLen = minOf(len, 0x10000L).toInt()
                val tail = ByteArray(tailLen)
                raf.seek(len - tailLen)
                raf.readFully(tail)
                val eocd = findEocd(tail) ?: return emptyList()
                val cdOffset = readU32(tail, eocd + 16).toLong() and 0xFFFFFFFFL
                if (cdOffset < 24 || cdOffset > len) return emptyList()
                val footer = ByteArray(24)
                raf.seek(cdOffset - 24)
                raf.readFully(footer)
                for (i in 0 until 16) {
                    if (footer[8 + i] != MAGIC[i]) return emptyList()
                }
                val size = readU64(footer, 0)
                if (size < 24 || size > MAX_BLOCK_SIZE || size > cdOffset - 8) return emptyList()
                val block = ByteArray((size + 8).toInt())
                raf.seek(cdOffset - size - 8)
                raf.readFully(block)
                parseBlock(block)
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun findEocd(b: ByteArray): Int? {
        for (i in b.size - 22 downTo 0) {
            if (b[i] == 0x50.toByte() && b[i + 1] == 0x4b.toByte() &&
                b[i + 2] == 0x05.toByte() && b[i + 3] == 0x06.toByte()
            ) {
                return i
            }
        }
        return null
    }

    private fun parseBlock(block: ByteArray): List<ByteArray> {
        val end = block.size - 24
        var off = 8
        while (off + 12 <= end) {
            val pairLen = readU64(block, off)
            if (pairLen < 4 || pairLen > (end - off - 8)) break
            val id = readU32(block, off + 8).toLong() and 0xFFFFFFFFL
            val valueStart = off + 12
            val valueEnd = (off + 8 + pairLen).toInt()
            if (id == BLOCK_ID_V2 || id == BLOCK_ID_V3) {
                val certs = parseSigners(block, valueStart, valueEnd)
                if (certs.isNotEmpty()) return certs
            }
            off = valueEnd
        }
        return emptyList()
    }

    private fun parseSigners(
        buf: ByteArray,
        start: Int,
        end: Int,
    ): List<ByteArray> {
        if (start + 4 > end) return emptyList()
        val outerLen = readU32(buf, start)
        if (outerLen < 0) return emptyList()
        val outerEnd = start + 4 + outerLen
        if (outerEnd > end) return emptyList()
        val out = mutableListOf<ByteArray>()
        var q = start + 4
        while (q + 4 <= outerEnd) {
            val signerLen = readU32(buf, q)
            if (signerLen < 0) break
            q += 4
            val signerEnd = q + signerLen
            if (signerEnd > outerEnd) break
            readSignerCerts(buf, q, signerEnd, out)
            q = signerEnd
        }
        return out
    }

    private fun readSignerCerts(
        buf: ByteArray,
        start: Int,
        end: Int,
        out: MutableList<ByteArray>,
    ) {
        var p = start
        if (p + 4 > end) return
        val sdLen = readU32(buf, p)
        if (sdLen < 0) return
        p += 4
        val sdEnd = p + sdLen
        if (sdEnd > end) return
        // signed data: digests (lp), certificates (lp sequence of lp cert), additional attributes (lp)
        var s = p
        if (s + 4 > sdEnd) return
        val digestsLen = readU32(buf, s)
        if (digestsLen < 0) return
        s += 4 + digestsLen
        if (s + 4 > sdEnd) return
        val certsLen = readU32(buf, s)
        if (certsLen < 0) return
        s += 4
        val certsEnd = s + certsLen
        if (certsEnd > sdEnd) return
        var c = s
        while (c + 4 <= certsEnd) {
            val cl = readU32(buf, c)
            if (cl < 0) break
            c += 4
            if (c + cl > certsEnd) break
            out.add(buf.copyOfRange(c, c + cl))
            c += cl
        }
    }

    private fun readU32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun readU64(b: ByteArray, off: Int): Long =
        (readU32(b, off).toLong() and 0xFFFFFFFFL) or (readU32(b, off + 4).toLong() shl 32)
}
