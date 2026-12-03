package com.nextvm.core.model

/**
 * 路径欺骗策略（控制流）。所有"要不要合成"的判断都走这里，保证豁免优先级唯一。
 *
 * 优先级（从高到低）：
 *   1. guest 在豁免名单            -> 不做任何路径形态欺骗（返回 false）
 *   2. 该路径族被显式关闭           -> 不合成
 *   3. guest 在 PATH_FIDELITY_WHITELIST -> 合成
 *   4. 其余                         -> 不合成
 *
 * 注意：返回 false 只表示"不产生合成路径"，**不影响沙箱隔离**——
 * 规则表照常注册，guest 的 I/O 仍然落在容器私有目录。
 *
 * v144 诊断：每个 (pkg, kind) 首次决策写一行到 `files/v144-spoof-decision.log`
 * （热路径只做一次 set 查询）。说明见 docs/现状/现状-路径欺骗分层与危险现象.md
 */
object PathPolicy {

    /** 已记录的 (pkg|kind)，避免热路径刷屏 */
    private val traced = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    fun isGuestExempt(packageName: String): Boolean =
        PathSpoofConfig.isGuestExempt(packageName)

    /** 该 guest 的该路径族是否启用"合成路径"（路径形态欺骗）。 */
    fun isSpoofEnabled(kind: PathKind, packageName: String): Boolean {
        // 三个条件都求值（均为纯查询）：既保持返回值与原短路逻辑一致，
        // 又能在诊断里看到"被哪一关挡住"。
        val exempt = PathSpoofConfig.isGuestExempt(packageName)
        val kindOn = PathSpoofConfig.isKindEnabled(kind.name)
        val listed = VirtualConstants.isPathFidelityGuest(packageName)
        val result = !exempt && kindOn && listed
        if (traced.add(packageName + "|" + kind.name)) {
            trace(kind, packageName, exempt, kindOn, listed, result)
        }
        return result
    }

    /** 该 guest 是否需要注册"宿主路径 -> 沙箱"的翻译规则（隔离）。恒为 true，除非将来加开关。 */
    fun isRedirectionEnabled(packageName: String): Boolean = true

    private fun trace(
        kind: PathKind,
        pkg: String,
        exempt: Boolean,
        kindOn: Boolean,
        listed: Boolean,
        result: Boolean
    ) {
        val line = buildString {
            append("pkg=").append(pkg)
            append(" kind=").append(kind.name)
            append(" exempt=").append(exempt)
            append(" kindOn=").append(kindOn)
            append(" listed=").append(listed)
            append(" loaded=").append(PathSpoofConfig.isLoaded())
            append(" tier=").append(PathSpoofConfig.tierOf(pkg))
            append(" spoofList=").append(PathSpoofConfig.spoofList())
            append(" exemptList=").append(PathSpoofConfig.exemptList())
            append(" => ").append(result)
            append('\n')
        }
        try {
            val f = java.io.File(
                "/data/user/0/" + VirtualConstants.HOST_PACKAGE + "/files/v144-spoof-decision.log"
            )
            f.appendText(line)
        } catch (_: Throwable) {
            // 诊断失败不影响决策
        }
    }
}
