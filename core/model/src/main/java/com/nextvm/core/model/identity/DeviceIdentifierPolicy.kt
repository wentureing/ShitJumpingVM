package com.nextvm.core.model.identity

/** 设备标识 API 枚举（方法名 → 枚举）。 */
enum class DeviceIdentifierApi {
    IMEI,
    MEID,
    DEVICE_ID,
    SUBSCRIBER_ID,
    SIM_SERIAL,
    SERIAL;

    companion object {
        private val BY_METHOD = mapOf(
            "getImei" to IMEI,
            "getImeiForSlot" to IMEI,
            "getDeviceId" to DEVICE_ID,
            "getDeviceIdForPhone" to DEVICE_ID,
            "getDeviceIdWithFeature" to DEVICE_ID,
            "getMeid" to MEID,
            "getMeidForSlot" to MEID,
            "getSubscriberId" to SUBSCRIBER_ID,
            "getSubscriberIdForSubscriber" to SUBSCRIBER_ID,
            "getSimSerialNumber" to SIM_SERIAL,
            "getSerial" to SERIAL
        )

        fun fromMethodName(methodName: String): DeviceIdentifierApi? = BY_METHOD[methodName]
    }
}

sealed class IdentifierOutcome {
    data class Value(val value: String?) : IdentifierOutcome()
    data class Throws(val type: String, val message: String) : IdentifierOutcome()
    data object PassThrough : IdentifierOutcome()
}

/**
 * 设备标识异常语义决策（纯逻辑）。
 * 镜像文档：docs/代码镜像/core/model/identity/DeviceIdentifierPolicy.md
 */
object DeviceIdentifierPolicy {

    const val DENIED_MESSAGE_TEMPLATE =
        "The uid %d does not meet the requirements to access device identifiers."
    const val TYPE_SECURITY_EXCEPTION = "SecurityException"

    const val MODE_NULL = "null"
    const val MODE_INHERIT = "inherit"
    const val MODE_DERIVE = "derive"

    fun isLockedApi(api: DeviceIdentifierApi, sdkInt: Int): Boolean =
        sdkInt >= lockSdk(api)

    /** 真机/Gaia 的异常文案带方法名前缀（`getImeiForSlot: …` / `getSerial: …`）。 */
    fun messagePrefix(api: DeviceIdentifierApi): String = when (api) {
        DeviceIdentifierApi.IMEI -> "getImeiForSlot: "
        DeviceIdentifierApi.MEID -> "getMeidForSlot: "
        DeviceIdentifierApi.DEVICE_ID -> "getDeviceId: "
        DeviceIdentifierApi.SUBSCRIBER_ID -> "getSubscriberIdForSubscriber: "
        DeviceIdentifierApi.SIM_SERIAL -> "getIccSerialNumber: "
        DeviceIdentifierApi.SERIAL -> "getSerial: "
    }

    private fun lockSdk(api: DeviceIdentifierApi): Int = when (api) {
        DeviceIdentifierApi.IMEI,
        DeviceIdentifierApi.MEID,
        DeviceIdentifierApi.DEVICE_ID,
        DeviceIdentifierApi.SUBSCRIBER_ID,
        DeviceIdentifierApi.SIM_SERIAL,
        DeviceIdentifierApi.SERIAL -> LOCK_SDK
    }

    fun decide(
        api: DeviceIdentifierApi,
        sdkInt: Int,
        mode: String,
        uid: Int,
        configuredValue: String? = null
    ): IdentifierOutcome {
        if (!isLockedApi(api, sdkInt)) return IdentifierOutcome.PassThrough
        return when (mode) {
            MODE_NULL -> denied(api, uid)
            MODE_INHERIT, MODE_DERIVE -> {
                if (configuredValue.isNullOrEmpty()) denied(api, uid)
                else IdentifierOutcome.Value(configuredValue!!)
            }
            else -> IdentifierOutcome.PassThrough
        }
    }

    private fun denied(api: DeviceIdentifierApi, uid: Int): IdentifierOutcome.Throws =
        IdentifierOutcome.Throws(
            TYPE_SECURITY_EXCEPTION,
            messagePrefix(api) + String.format(DENIED_MESSAGE_TEMPLATE, uid)
        )

    private const val LOCK_SDK = 29
}
