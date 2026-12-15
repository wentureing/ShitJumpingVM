package com.nextvm.core.binder.proxy.launch

/** 跨包启动决策（S3，2026-12-15）：纯逻辑，可 host 单测。 */
enum class CrossPackageLaunchAction {
    /** 交给原有路径（AMS / 虚拟包改写）。 */
    PASS,
    /** guest 显式启动宿主用户安装包但不在白名单 → ActivityNotFoundException。 */
    DENY_NOT_FOUND,
}

/**
 * 跨包启动门（不含 binder 细节）。
 *
 * 规则（见 docs/设计/设计-包代理职责拆分与跨包白名单-20261215.md §2.2）：
 * - 未指名包 / 宿主自身包 / 非宿主用户安装包（系统包等）→ PASS；
 * - 宿主用户安装包 + 白名单命中 → PASS（允许拉起真实宿主应用）；
 * - 宿主用户安装包 + 不在白名单 → DENY_NOT_FOUND。
 */
object CrossPackageLaunchPolicy {

    fun decide(
        targetPackage: String?,
        hostPackageName: String,
        isHostUserInstalled: Boolean,
        whitelisted: Boolean,
    ): CrossPackageLaunchAction {
        if (targetPackage.isNullOrEmpty()) return CrossPackageLaunchAction.PASS
        if (targetPackage == hostPackageName) return CrossPackageLaunchAction.PASS
        if (!isHostUserInstalled) return CrossPackageLaunchAction.PASS
        return if (whitelisted) CrossPackageLaunchAction.PASS
        else CrossPackageLaunchAction.DENY_NOT_FOUND
    }
}
