package com.nextvm.core.virtualization.identity

import com.nextvm.core.common.DebugTrace
import com.nextvm.core.common.findField
import com.nextvm.core.model.identity.DeviceIdentity
import com.nextvm.core.model.identity.DeviceIdentityDeriver
import com.nextvm.core.model.identity.IdentityField
import com.nextvm.core.model.identity.IdentityFile
import com.nextvm.core.model.identity.IdentitySources
import java.io.File

/** guest 进程级设备身份单例。镜像文档：docs/代码镜像/core/virtualization/identity/GuestProcessIdentity.md */
object GuestProcessIdentity {

    @Volatile
    private var current: DeviceIdentity? = null

    /** 进程入口：读 identity.json（失败走纯派生兜底），只写 debug-trace（不写 GuestBreadcrumb）。 */
    fun install(instanceId: String, identityDir: File? = null) {
        val fromFile = identityDir?.let { IdentityFile.read(IdentityFile.fileOf(it)) }
        val identity = fromFile ?: fallback(instanceId)
        current = identity
        applyAndroidId(identity.androidId)
        DebugTrace.event(
            "identity",
            "install instance=$instanceId src=${if (fromFile != null) "file" else "fallback"} " +
                "androidId=${mask(identity.androidId)} imei=${mask(identity.imei)}"
        )
    }

    /**
     * 让 guest 进程内 Settings.Secure.getString(ANDROID_ID) 读到派生值。
     * Android 15 的 Settings.Secure.getStringForUser 先查 sNameValueCache.mValues（AOSP Settings.java 已核对），
     * 且 guest 进程内存独立（fork COW）→ 只影响本 guest 进程。
     */
    private fun applyAndroidId(androidId: String?) {
        if (androidId.isNullOrEmpty()) return
        try {
            val secureClass = Class.forName("android.provider.Settings\$Secure")
            val cacheField = findField(secureClass, "sNameValueCache") ?: run {
                DebugTrace.event("identity", "android_id override FAIL: no sNameValueCache")
                return
            }
            cacheField.isAccessible = true
            val cache = cacheField.get(null) ?: return
            val valuesField = findField(cache.javaClass, "mValues") ?: run {
                DebugTrace.event("identity", "android_id override FAIL: no mValues")
                return
            }
            valuesField.isAccessible = true
            @Suppress("UNCHECKED_CAST")
            val values = valuesField.get(cache) as? MutableMap<String, String> ?: run {
                DebugTrace.event("identity", "android_id override FAIL: mValues type")
                return
            }
            values["android_id"] = androidId
            DebugTrace.event("identity", "android_id override installed len=${androidId.length}")
        } catch (t: Throwable) {
            DebugTrace.event("identity", "android_id override FAIL: ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    fun current(): DeviceIdentity? = current

    fun androidId(): String? = current?.androidId

    fun imei(): String? = current?.imei

    fun value(key: String): String? = current?.value(key)

    fun clear() {
        current = null
    }

    private fun fallback(instanceId: String): DeviceIdentity {
        val fields = linkedMapOf(
            DeviceIdentity.KEY_MODEL to IdentityField(
                runCatching { android.os.Build.MODEL }.getOrNull(), IdentitySources.INHERIT
            ),
            DeviceIdentity.KEY_BRAND to IdentityField(
                runCatching { android.os.Build.BRAND }.getOrNull(), IdentitySources.INHERIT
            ),
            DeviceIdentity.KEY_ANDROID_ID to IdentityField(
                DeviceIdentityDeriver.androidId(instanceId), IdentitySources.DERIVE
            ),
            DeviceIdentity.KEY_IMEI to IdentityField(null, IdentitySources.NULL),
            DeviceIdentity.KEY_IMEI_MODE to IdentityField("null", IdentitySources.CONFIG)
        )
        return DeviceIdentity(
            instanceId = instanceId,
            generatedFrom = "fallback",
            fields = fields
        )
    }

    private fun mask(v: String?): String = when {
        v == null -> "null"
        v.length <= 6 -> v
        else -> v.take(4) + "…" + v.takeLast(2)
    }
}
