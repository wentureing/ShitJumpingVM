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
        "The uid %d does not meet the requirements to access device identifiers"
    const val TYPE_SECURITY_EXCEPTION = "SecurityException"

    const val MODE_NULL = "null"
    const val MODE_INHERIT = "inherit"
    const val MODE_DERIVE = "derive"

    /** Android 10（API 29）起设备标识对普通 app 全部锁死（与 targetSdk 无关）。 */
    private const val SDK_DEVICE_ID_LOCK = 29

    fun isLockedApi(api: DeviceIdentifierApi, sdkInt: Int): Boolean {
        return sdkInt >= SDK_DEVICE_ID_LOCK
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
            MODE_NULL -> denied(uid)
            MODE_INHERIT, MODE_DERIVE -> {
                if (configuredValue.isNullOrEmpty()) denied(uid)
                else IdentifierOutcome.Value(configuredValue!!)
            }
            else -> IdentifierOutcome.PassThrough
        }
    }

    private fun denied(uid: Int): IdentifierOutcome.Throws =
        IdentifierOutcome.Throws(
            TYPE_SECURITY_EXCEPTION,
            String.format(DENIED_MESSAGE_TEMPLATE, uid)
        )
}
