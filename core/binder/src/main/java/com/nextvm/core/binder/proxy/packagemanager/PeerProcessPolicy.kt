package com.nextvm.core.binder.proxy.packagemanager

/**
 * 同 uid 进程 / 线程名收敛骨架（2026-12-17，D7）：
 * - ENV peers = [com.nextvm.app, com.deepseek.chat, com.sandbox.probe]（暴露容器与其它 guest）
 * - RT threads suspect = [nextvm-diag, nextvm-diag]（线程名暴露 hook 框架）
 * 骨架：占位，未接线。
 * 镜像文档：docs/代码镜像/core/binder/proxy/packagemanager/PeerProcessPolicy.md
 */
object PeerProcessPolicy {

    /** TODO(2026-12-17): 过滤同 uid 进程列表（去掉容器自身与其它 guest）；当前占位原样返回。 */
    fun filter(peers: List<String>, selfPackage: String): List<String> = peers

    /** TODO(2026-12-17): 诊断线程名中性化（nextvm-diag → 中性名）；当前占位原样返回。 */
    fun threadName(original: String): String = original
}
