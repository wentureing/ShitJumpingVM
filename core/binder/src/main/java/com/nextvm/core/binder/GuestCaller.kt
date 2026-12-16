package com.nextvm.core.binder

import com.nextvm.core.model.VirtualConstants

/**
 * guest 判定单一来源（骨架）：取代散落的 myPid / 实例+静态 / 进程名 / 空 pidToInstance 判定。
 * 镜像文档：docs/代码镜像/core/binder/GuestCaller.md
 */
object GuestCaller {

    fun cachedSlot(): Int = VirtualCallerResolver.cachedSlotOrMinusOne()

    fun currentProcessName(): String? {
        return runCatching {
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                android.app.Application.getProcessName()
            } else {
                val at = Class.forName("android.app.ActivityThread")
                val m = at.getDeclaredMethod("currentProcessName")
                m.isAccessible = true
                m.invoke(null) as? String
            }
        }.getOrNull()
    }

    /** 本进程是否 guest：slot 已缓存，或进程名已改成 guest 包名（非宿主/宿主子进程）。 */
    fun isGuestProcess(): Boolean {
        if (cachedSlot() >= 0) return true
        val name = currentProcessName() ?: return false
        if (name == VirtualConstants.HOST_PACKAGE) return false
        if (name.startsWith(VirtualConstants.HOST_PACKAGE + ":")) return false
        return name.isNotBlank()
    }

    /** guest 包名（进程改名后）；非 guest 或未改名返回 null。 */
    fun currentPackage(): String? {
        if (!isGuestProcess()) return null
        val name = currentProcessName() ?: return null
        return name.substringBefore(':').ifEmpty { null }
    }
}
