package com.nextvm.core.model.identity

import java.security.MessageDigest

/**
 * 纯派生规则（算法搬自 IdentitySpoofingEngine，规则 10 等价）。
 * 镜像文档：docs/代码镜像/core/model/identity/DeviceIdentityDeriver.md
 */
object DeviceIdentityDeriver {

    fun androidId(instanceId: String): String =
        sha256Hex("nextvm_android_id_$instanceId").take(16)

    fun imei(instanceId: String): String {
        val hash = sha256Hex("nextvm_imei_$instanceId")
        val digits = hash.filter { it.isDigit() }
        val tac = "35${digits.take(6)}"
        val snr = digits.drop(6).take(6)
        val body = "$tac$snr".take(14).padEnd(14, '0')
        return body + luhnCheckDigit(body)
    }

    fun imsi(instanceId: String, mcc: String = "310", mnc: String = "260"): String {
        val effectiveMcc = mcc.ifEmpty { "310" }
        val effectiveMnc = mnc.ifEmpty { "260" }
        val hash = sha256Hex("nextvm_imsi_$instanceId")
        val msin = hash.filter { it.isDigit() }
            .take(15 - effectiveMcc.length - effectiveMnc.length)
        return "$effectiveMcc$effectiveMnc$msin".take(15).padEnd(15, '0')
    }

    fun phone(instanceId: String): String {
        val hash = sha256Hex("nextvm_phone_$instanceId")
        val digits = hash.filter { it.isDigit() }.take(10)
        return "+1$digits"
    }

    fun simSerial(instanceId: String): String {
        val hash = sha256Hex("nextvm_sim_$instanceId")
        val digits = hash.filter { it.isDigit() }.take(18)
        return "89$digits".take(20).padEnd(20, '0')
    }

    fun macAddress(instanceId: String): String {
        val hash = sha256Hex("nextvm_mac_$instanceId")
        val bytes = hash.take(12)
        val firstByte = (bytes.take(2).toInt(16) or 0x02) and 0xFE
        val rest = bytes.drop(2).chunked(2).joinToString(":")
        return String.format("%02x:%s", firstByte, rest)
    }

    fun serial(seed: String): String =
        sha256Hex("nextvm_serial_$seed").uppercase().take(16)

    fun advertisingId(instanceId: String): String {
        val hash = sha256Hex("nextvm_adid_$instanceId")
        return "${hash.substring(0, 8)}-${hash.substring(8, 12)}-4${hash.substring(13, 16)}-" +
            "${hash.substring(16, 20)}-${hash.substring(20, 32)}"
    }

    fun luhnCheckDigit(number: String): Char {
        var sum = 0
        var alternate = true
        for (i in number.length - 1 downTo 0) {
            var n = number[i] - '0'
            if (alternate) {
                n *= 2
                if (n > 9) n -= 9
            }
            sum += n
            alternate = !alternate
        }
        return ((10 - (sum % 10)) % 10 + '0'.code).toChar()
    }

    private fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(input.toByteArray()).joinToString("") {
            (it.toInt() and 0xff).toString(16).padStart(2, '0')
        }
    }
}
