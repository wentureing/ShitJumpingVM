package com.nextvm.core.virtualization.identity

import android.content.ContentResolver
import android.os.Bundle
import com.nextvm.core.common.DebugTrace
import com.nextvm.core.common.findField
import com.nextvm.core.model.identity.DeviceIdentity
import com.nextvm.core.model.identity.DeviceIdentityDeriver
import com.nextvm.core.model.identity.IdentityField
import com.nextvm.core.model.identity.IdentityFile
import com.nextvm.core.model.identity.IdentitySources
import java.io.File
import java.lang.reflect.InvocationHandler
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Proxy

/** guest 进程级设备身份单例。镜像文档：docs/代码镜像/core/virtualization/identity/GuestProcessIdentity.md */
object GuestProcessIdentity {

    @Volatile
    private var current: DeviceIdentity? = null

    /** 进程入口：读 identity.json（失败走纯派生兜底），只写 debug-trace（不写 GuestBreadcrumb）。 */
    fun install(instanceId: String, identityDir: File? = null, resolver: ContentResolver? = null) {
        val fromFile = identityDir?.let { IdentityFile.read(IdentityFile.fileOf(it)) }
        val identity = fromFile ?: fallback(instanceId)
        current = identity
        applyAndroidId(identity.androidId, resolver)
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

    /**
     * 让 guest 进程内 Settings.Secure.getString(ANDROID_ID) 读到派生值。
     *
     * AOSP Android 15 `Settings$Secure.sNameValueCache.getStringForUser`：
     * - 只有 `mGenerationTrackers[name] != null` 且未变时才走 `mValues` 缓存（首次会查 provider 并覆盖缓存）；
     * - 实际读取走 `mProviderHolder.mContentProvider.call(attributionSource, authority, "GET_secure", name, args)`。
     * 因此两处都装：mValues（快路径）+ mContentProvider 动态代理（拦截 settings 的 call）。
     * guest 进程内存独立（fork COW）→ 只影响本 guest 进程。
     */
    private fun applyAndroidId(androidId: String?, resolver: ContentResolver?) {
        if (androidId.isNullOrEmpty()) return
        try {
            val secureClass = Class.forName("android.provider.Settings\$Secure")
            val cacheField = findField(secureClass, "sNameValueCache") ?: run {
                DebugTrace.event("identity", "android_id override FAIL: no sNameValueCache")
                return
            }
            cacheField.isAccessible = true
            val cache = cacheField.get(null) ?: return

            val valuesField = findField(cache.javaClass, "mValues")
            valuesField?.isAccessible = true
            @Suppress("UNCHECKED_CAST")
            (valuesField?.get(cache) as? MutableMap<String, String>)?.put("android_id", androidId)

            installSettingsProviderProxy(cache, androidId, resolver)
            DebugTrace.event("identity", "android_id override installed len=${androidId.length}")
        } catch (t: Throwable) {
            DebugTrace.event("identity", "android_id override FAIL: ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    private fun installSettingsProviderProxy(cache: Any, androidId: String, resolver: ContentResolver?) {
        val holderField = findField(cache.javaClass, "mProviderHolder") ?: return
        holderField.isAccessible = true
        val holder = holderField.get(cache) ?: return
        val providerField = findField(holder.javaClass, "mContentProvider") ?: return
        providerField.isAccessible = true
        val real = providerField.get(holder) ?: acquireSettingsProvider(resolver)
        if (real == null) {
            DebugTrace.event("identity", "android_id provider proxy skipped: no real provider")
            return
        }
        val delegate = real
        val icpClass = Class.forName("android.content.IContentProvider")
        val handler = InvocationHandler { _, method, args ->
            if (method.name == "call" && args != null && args.size >= 4 && args[3] == "android_id") {
                return@InvocationHandler Bundle().apply { putString("value", androidId) }
            }
            try {
                if (args == null) method.invoke(delegate) else method.invoke(delegate, *args)
            } catch (e: InvocationTargetException) {
                throw e.cause ?: e
            }
        }
        val proxy = Proxy.newProxyInstance(icpClass.classLoader, arrayOf(icpClass), handler)
        providerField.set(holder, proxy)
        DebugTrace.event("identity", "android_id provider proxy installed")
    }

    private fun acquireSettingsProvider(resolver: ContentResolver?): Any? {
        if (resolver == null) return null
        return runCatching {
            val m = ContentResolver::class.java.getDeclaredMethod(
                "acquireProvider", String::class.java
            )
            m.isAccessible = true
            m.invoke(resolver, "settings")
        }.getOrNull()
    }

    private fun mask(v: String?): String = when {
        v == null -> "null"
        v.length <= 6 -> v
        else -> v.take(4) + "…" + v.takeLast(2)
    }
}
