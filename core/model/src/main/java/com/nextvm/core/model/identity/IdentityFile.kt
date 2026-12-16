package com.nextvm.core.model.identity

import java.io.File

/** identity.json 读写与 schema 校验（骨架，镜像文档：docs/代码镜像/core/model/identity/IdentityFile.md） */
object IdentityFile {
    const val FILE_NAME = "identity.json"

    fun fileOf(dir: File): File = File(dir, FILE_NAME)

    fun read(file: File): DeviceIdentity? = TODO("批次 I 实现")

    fun write(file: File, identity: DeviceIdentity): Boolean = TODO("批次 I 实现")

    fun encode(identity: DeviceIdentity): String = TODO("批次 I 实现")

    fun decode(json: String): DeviceIdentity? = TODO("批次 I 实现")

    fun isValid(identity: DeviceIdentity): Boolean = TODO("批次 I 实现")
}
