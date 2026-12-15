package com.nextvm.core.binder.proxy.packagemanager

import android.content.pm.ApplicationInfo

/**
 * 宿主真实 PM 查询（直接调原始 IPackageManager，绕开 PackageManagerProxy 自身）。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/HostPackageQuery.md
 */
object HostPackageQuery {

    @Volatile private var original: Any? = null

    fun attach(original: Any) {
        this.original = original
    }

    fun applicationInfo(packageName: String): ApplicationInfo? {
        return try {
            val m = method("getApplicationInfo", 3, expectsLongAt = 1)
                ?: return null
            m.invoke(original, packageName, 0L, 0) as? ApplicationInfo
        } catch (_: Throwable) {
            null
        }
    }

    fun installedApplicationPackages(): List<String> {
        return try {
            val m = method("getInstalledApplications", 2, expectsLongAt = 0)
                ?: return emptyList()
            val raw = m.invoke(original, 0L, 0)
            val list: List<*>? = when (raw) {
                is List<*> -> raw
                null -> null
                else -> try {
                    raw.javaClass.getMethod("getList").invoke(raw) as? List<*>
                } catch (_: Throwable) {
                    null
                }
            }
            list?.mapNotNull { (it as? ApplicationInfo)?.packageName }?.sorted() ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun method(
        name: String,
        argc: Int,
        expectsLongAt: Int,
    ): java.lang.reflect.Method? {
        val orig = original ?: return null
        return orig.javaClass.methods.firstOrNull {
            it.name == name &&
                it.parameterTypes.size == argc &&
                isLong(it.parameterTypes[expectsLongAt])
        }
    }

    private fun isLong(t: Class<*>): Boolean =
        t == java.lang.Long.TYPE || t == java.lang.Long::class.java
}
