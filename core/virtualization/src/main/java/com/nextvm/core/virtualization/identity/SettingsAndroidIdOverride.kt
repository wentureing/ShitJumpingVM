package com.nextvm.core.virtualization.identity

import android.content.ContentResolver
import android.os.Bundle
import com.nextvm.core.common.DebugTrace
import com.nextvm.core.common.findField
import java.lang.reflect.InvocationHandler
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Proxy

/**
 * ANDROID_ID 进程内覆盖（AOSP Settings$Secure.sNameValueCache 适配层）。
 * 镜像文档：docs/代码镜像/core/virtualization/identity/SettingsAndroidIdOverride.md
 */
object SettingsAndroidIdOverride {

    /**
     * AOSP Android 15 `Settings$Secure.sNameValueCache.getStringForUser`：
     * - 仅 `mGenerationTrackers[name] != null` 且未变时走 `mValues` 缓存（首次会查 provider 并覆盖缓存）；
     * - 实际读取走 `mProviderHolder.mContentProvider.call(attributionSource, authority, "GET_secure", name, args)`。
     * 因此两处都装：mValues（快路径）+ mContentProvider 动态代理（拦 settings 的 call）。
     * guest 进程内存独立（fork COW）→ 只影响本 guest 进程。
     */
    fun apply(androidId: String?, resolver: ContentResolver?) {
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
}
