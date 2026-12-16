package com.nextvm.core.virtualization.identity

import com.nextvm.core.common.DebugTrace
import com.nextvm.core.model.identity.DeviceIdentity
import java.io.File

/** guest 进程级设备身份单例（骨架，镜像文档：docs/代码镜像/core/virtualization/identity/GuestProcessIdentity.md） */
object GuestProcessIdentity {

    @Volatile
    private var current: DeviceIdentity? = null

    /** 批次 I 骨架：只记录安装点，不读文件/不派生（零行为变化）。 */
    fun install(instanceId: String, identityDir: File? = null) {
        DebugTrace.event(
            "identity",
            "install instance=$instanceId dir=${identityDir?.absolutePath ?: "null"} state=stub"
        )
    }

    fun current(): DeviceIdentity? = current

    fun androidId(): String? = current?.androidId

    fun clear() {
        current = null
    }
}
