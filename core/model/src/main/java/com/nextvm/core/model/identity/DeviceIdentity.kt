package com.nextvm.core.model.identity

/** 设备身份字段来源常量（对应 identity.json 的 fields[key].source）。 */
object IdentitySources {
    const val INHERIT = "inherit"
    const val DERIVE = "derive"
    const val MANUAL = "manual"
    const val CONFIG = "config"
    const val NULL = "null"
    const val UNKNOWN = "unknown"
}

data class IdentityField(
    val value: String? = null,
    val source: String = IdentitySources.UNKNOWN
)

/** 设备身份真相（identity.json），镜像文档：docs/代码镜像/core/model/identity/DeviceIdentity.md */
data class DeviceIdentity(
    val schema: Int = 1,
    val instanceId: String = "",
    val packageName: String = "",
    val generatedAt: String = "",
    val generatedFrom: String = "host",
    val fields: Map<String, IdentityField> = emptyMap()
) {
    companion object {
        const val SCHEMA = 1
        const val KEY_MODEL = "model"
        const val KEY_BRAND = "brand"
        const val KEY_SDK_INT = "sdkInt"
        const val KEY_ANDROID_ID = "androidId"
        const val KEY_IMEI = "imei"
        const val KEY_IMEI_MODE = "imeiMode"
        const val KEY_IMSI = "imsi"
        const val KEY_MAC_ADDRESS = "macAddress"
        const val KEY_SERIAL = "serial"
        const val KEY_ADVERTISING_ID = "advertisingId"
    }

    fun value(key: String): String? = fields[key]?.value

    val androidId: String? get() = value(KEY_ANDROID_ID)
    val imei: String? get() = value(KEY_IMEI)
    val imsi: String? get() = value(KEY_IMSI)
    val macAddress: String? get() = value(KEY_MAC_ADDRESS)

    fun withField(key: String, value: String?, source: String): DeviceIdentity =
        copy(fields = fields + (key to IdentityField(value, source)))
}
