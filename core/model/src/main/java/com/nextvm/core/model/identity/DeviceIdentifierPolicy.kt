package com.nextvm.core.model.identity

/** 设备标识 API 枚举（批次 III 骨架）。 */
enum class DeviceIdentifierApi {
    IMEI,
    MEID,
    DEVICE_ID,
    SUBSCRIBER_ID,
    SIM_SERIAL,
    SERIAL;

    companion object {
        fun fromMethodName(methodName: String): DeviceIdentifierApi? = TODO("批次 III 实现")
    }
}

sealed class IdentifierOutcome {
    data class Value(val value: String?) : IdentifierOutcome()
    data class Throws(val type: String, val message: String) : IdentifierOutcome()
    data object PassThrough : IdentifierOutcome()
}

/** 设备标识异常语义决策（骨架，镜像文档：docs/代码镜像/core/model/identity/DeviceIdentifierPolicy.md） */
object DeviceIdentifierPolicy {
    const val DENIED_MESSAGE_TEMPLATE =
        "The uid %d does not meet the requirements to access device identifiers"
    const val MODE_NULL = "null"
    const val MODE_INHERIT = "inherit"
    const val MODE_DERIVE = "derive"

    fun isLockedApi(api: DeviceIdentifierApi, sdkInt: Int): Boolean = TODO("批次 III 实现")

    fun decide(
        api: DeviceIdentifierApi,
        sdkInt: Int,
        mode: String,
        uid: Int
    ): IdentifierOutcome = TODO("批次 III 实现")
}
