package com.nextvm.core.binder.proxy.packagemanager

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo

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

    /** 宿主全部已安装包（反射原始 PM；flags 透传 GET_SIGNATURES/GET_PERMISSIONS 等）。 */
    fun installedPackages(flags: Int): List<PackageInfo> =
        invokeList("getInstalledPackages", flags).mapNotNull { it as? PackageInfo }

    /** 宿主全部已安装应用（反射原始 PM）。 */
    fun installedApplications(flags: Int): List<ApplicationInfo> =
        invokeList("getInstalledApplications", flags).mapNotNull { it as? ApplicationInfo }

    private fun invokeList(name: String, flags: Int): List<*> {
        val orig = original ?: return emptyList<Any>()
        val m = orig.javaClass.methods.firstOrNull {
            it.name == name && it.parameterTypes.size == 2 && isNumeric(it.parameterTypes[0])
        } ?: return emptyList<Any>()
        val first = if (isLong(m.parameterTypes[0])) flags.toLong() else flags
        val raw = m.invoke(orig, first, 0)
        return when (raw) {
            is List<*> -> raw
            null -> emptyList<Any>()
            else -> try {
                (raw.javaClass.getMethod("getList").invoke(raw) as? List<*>).orEmpty()
            } catch (_: Throwable) {
                emptyList<Any>()
            }
        }
    }

    private fun isNumeric(t: Class<*>): Boolean =
        isLong(t) || t == Integer.TYPE || t == Integer::class.java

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
