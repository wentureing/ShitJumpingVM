package com.nextvm.core.virtualization.identity

import android.content.ContentResolver
import com.nextvm.core.common.DebugTrace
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
    fun install(instanceId: String, identityDir: File? = null, resolver: ContentResolver? = null) {
        val fromFile = identityDir?.let { IdentityFile.read(IdentityFile.fileOf(it)) }
        val identity = fromFile ?: fallback(instanceId)
        current = identity
        SettingsAndroidIdOverride.apply(identity.androidId, resolver)
        DebugTrace.event(
            "identity",
            "install instance=$instanceId src=${if (fromFile != null) "file" else "fallback"} " +
                "androidId=${mask(identity.androidId)} imei=${mask(identity.imei)}"
        )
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
