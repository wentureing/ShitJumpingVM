package com.nextvm.core.binder.proxy.packagemanager

import android.content.pm.PackageInfo

/**
 * 签名缓存骨架（2026-12-17，D5 剩余）：安装/注册时解析一次 signatures + signingInfo 并缓存，
 * 之后查询返回缓存（对齐真机「签名安装时确定」；见 docs 记录 §十八）。
 * 骨架：仅接口 + 占位，未接线。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/PackageSigningCache.md
 */
object PackageSigningCache {

    /** 缓存的签名数据；signingInfo 用 Any?（API 28+ 才有的类型，避免 <28 设备类加载问题）。 */
    data class Entry(
        val signatures: Array<android.content.pm.Signature>?,
        val signingInfo: Any?,
    )

    /** TODO(2026-12-17): 安装/注册时解析并缓存；查询时优先返回。当前占位返回 null。 */
    fun get(instanceId: String): Entry? = null

    /** TODO(2026-12-17): 写入缓存（安装/注册后调用）。 */
    fun put(instanceId: String, entry: Entry) {
        // TODO
    }

    /** TODO(2026-12-17): 卸载/删除实例时清理。 */
    fun remove(instanceId: String) {
        // TODO
    }

    /** TODO(2026-12-17): 把缓存写进 PackageInfo（未命中再走现有 fillLegacySignatures / fillSigningInfo）。 */
    fun apply(info: PackageInfo) {
        // TODO
    }
}
