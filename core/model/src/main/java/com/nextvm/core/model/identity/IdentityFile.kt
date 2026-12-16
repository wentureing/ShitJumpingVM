package com.nextvm.core.model.identity

import com.google.gson.Gson
import com.google.gson.GsonBuilder
import java.io.File

/**
 * identity.json 读写与 schema 校验。
 * 镜像文档：docs/代码镜像/core/model/identity/IdentityFile.md
 */
object IdentityFile {

    const val FILE_NAME = "identity.json"

    private val gson: Gson = GsonBuilder()
        .setPrettyPrinting()
        .disableHtmlEscaping()
        .create()

    fun fileOf(dir: File): File = File(dir, FILE_NAME)

    fun read(file: File): DeviceIdentity? {
        return try {
            if (!file.exists() || !file.isFile) return null
            decode(file.readText(Charsets.UTF_8))
        } catch (_: Throwable) {
            null
        }
    }

    fun write(file: File, identity: DeviceIdentity): Boolean {
        return try {
            if (!isValid(identity)) return false
            val parent = file.parentFile
            if (parent != null && !parent.exists()) {
                parent.mkdirs()
            }
            val tmp = File(parent, FILE_NAME + ".tmp")
            tmp.writeText(encode(identity), Charsets.UTF_8)
            if (file.exists()) file.delete()
            tmp.renameTo(file)
        } catch (_: Throwable) {
            false
        }
    }

    fun encode(identity: DeviceIdentity): String = gson.toJson(identity)

    fun decode(json: String): DeviceIdentity? {
        return try {
            val identity = gson.fromJson(json, DeviceIdentity::class.java) ?: return null
            if (!isValid(identity)) null else identity
        } catch (_: Throwable) {
            null
        }
    }

    fun isValid(identity: DeviceIdentity): Boolean {
        if (identity.schema != DeviceIdentity.SCHEMA) return false
        if (identity.instanceId.isBlank()) return false
        return identity.fields.values.all { it.source.isNotBlank() }
    }
}
