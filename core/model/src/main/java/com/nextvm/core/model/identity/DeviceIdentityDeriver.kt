package com.nextvm.core.model.identity

/** 纯派生规则（骨架，镜像文档：docs/代码镜像/core/model/identity/DeviceIdentityDeriver.md） */
object DeviceIdentityDeriver {
    fun androidId(instanceId: String): String = TODO("批次 I 实现")

    fun imei(instanceId: String): String = TODO("批次 I 实现")

    fun imsi(instanceId: String, mcc: String = "310", mnc: String = "260"): String =
        TODO("批次 I 实现")

    fun phone(instanceId: String): String = TODO("批次 I 实现")

    fun simSerial(instanceId: String): String = TODO("批次 I 实现")

    fun macAddress(instanceId: String): String = TODO("批次 I 实现")

    fun serial(seed: String): String = TODO("批次 I 实现")

    fun advertisingId(instanceId: String): String = TODO("批次 I 实现")

    fun luhnCheckDigit(number: String): Char = TODO("批次 I 实现")
}
