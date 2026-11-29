package com.nextvm.core.model

import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * 路径欺骗配置：豁免名单 + 欺骗名单 + 每个路径族的开关。
 *
 * 持久化在 `<containerDataDir>/files/path_spoof.conf`，行式 `key=value` + `[节]` + `#` 注释，
 * 可被 CmdReceiver 增删（`SPOOF_EXEMPT_ADD` / `REMOVE` / `LIST`）。
 *
 * **不实时生效**：`load()` 在 Application.onCreate 调一次，改完需重启容器/guest。
 *
 * 语义（见 docs/设计/设计-澄清-欺骗与隔离与合成路径.md）：
 *   - 豁免 = 关掉「路径形态欺骗」（不产生合成路径），**保留沙箱隔离**（规则仍注册）
 *   - 欺骗名单 = 允许产生合成路径的包（原 `PATH_FIDELITY_WHITELIST`，改为配置驱动）
 *   - 两份名单都可通过配置文件修改，代码里不写死具体包
 */
object PathSpoofConfig {

    const val FILE_NAME = "path_spoof.conf"

    private const val SECTION_EXEMPT = "豁免名单"
    private const val SECTION_SPOOF = "欺骗名单"
    private const val SECTION_KINDS = "各族开关"
    private const val SECTION_CONTENT_ROOT = "内容目录外部化名单"
    private const val SECTION_DIAG_ROOTS = "诊断路径"
    private const val SECTION_TIERS = "层级档位"

    /** 豁免的包名（不做任何路径形态欺骗） */
    private val exemptPkgs = ConcurrentHashMap.newKeySet<String>()

    /** 允许产生合成路径的包名（pathFidelity 名单） */
    private val spoofPkgs = ConcurrentHashMap.newKeySet<String>()

    /** 显式关闭的路径族（缺省 = 开） */
    private val kindOff = ConcurrentHashMap.newKeySet<String>()

    /**
     * 内容目录外部化的包名（B 态）：`getFilesDir()` 等返回
     * `/storage/emulated/0/vsandbox/<pkg>/...`（真实可读、不含宿主包名）。
     *
     * 只对名单内的 guest 生效；不在名单 = 保持原行为。缺省含 via（WebView 需要）。
     * 说明见 docs/设计/设计-内容目录三态与真假取舍.md
     */
    private val contentRootPkgs = ConcurrentHashMap.newKeySet<String>()

    /**
     * 诊断路径前缀（**永不翻译**）。命中这些前缀的路径不参与任何路径重定向。
     *
     * 硬约束：不得包含 guest 数据形状（`/data/user/0/<guest>/` 等），否则隔离失效。
     * 说明见 docs/输出/变更/20261128-分层开关与日志配置计划.md §4.1
     */
    private val diagRoots = java.util.concurrent.CopyOnWriteArrayList<String>()

    /**
     * 每个包的档位（`bare` / `isolate` / `content` / `full`）。
     *
     * 档位是**配置预设**：查询时与显式名单叠加（显式节优先），不写死到集合里，
     * 这样"改档位"和"改名单"互不干扰。未配置 => bare（等价历史行为）。
     * 说明见 docs/设计/设计-白名单分级与hook生效矩阵.md
     */
    private val tierByPkg = ConcurrentHashMap<String, String>()

    @Volatile
    private var storeFile: File? = null

    @Volatile
    private var loaded: Boolean = false

    /** 在 Application.onCreate（容器主进程）与 guest bind 时各调一次。读失败时保持空集合 = 回到旧行为。 */
    @Synchronized
    fun load(dir: File) {
        val f = File(dir, FILE_NAME)
        storeFile = f
        exemptPkgs.clear()
        spoofPkgs.clear()
        kindOff.clear()
        contentRootPkgs.clear()
        diagRoots.clear()
        tierByPkg.clear()
        if (!f.exists()) {
            writeTemplate(f)
            loaded = true
            return
        }
        // 声明在 try 外：catch 之后的"缺节补默认"还要用它
        val seenSections = HashSet<String>()
        try {
            var section = ""
            for (raw in f.readLines()) {
                val line = raw.substringBefore('#').trim()
                if (line.isEmpty()) continue
                if (line.startsWith("[") && line.endsWith("]")) {
                    section = line.substring(1, line.length - 1).trim()
                    seenSections.add(section)
                    continue
                }
                when (section) {
                    SECTION_EXEMPT -> exemptPkgs.add(line)
                    SECTION_SPOOF -> spoofPkgs.add(line)
                    SECTION_CONTENT_ROOT -> contentRootPkgs.add(line)
                SECTION_DIAG_ROOTS -> if (line.endsWith("/") && !line.contains(".nextvm.app/virtual/data/") ) diagRoots.add(line)
                SECTION_TIERS -> {
                    val eq = line.indexOf('=')
                    if (eq > 0) {
                        val k = line.substring(0, eq).trim()
                        val v = line.substring(eq + 1).trim().lowercase()
                        if (k.isNotEmpty() && TIERS.contains(v)) tierByPkg[k] = v
                    }
                }
                SECTION_KINDS -> {
                        val eq = line.indexOf('=')
                        if (eq > 0) {
                            val k = line.substring(0, eq).trim()
                            val v = line.substring(eq + 1).trim()
                            if (v.equals("off", ignoreCase = true)) kindOff.add(k)
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            // 读失败：保持空集合（全部不豁免、全部族开启）= 旧行为
        }
        // 旧配置文件不补新节 => 新功能静默失效（已踩两次）。
        // 这里只对"升级新增的两节"补默认值，老节保持用户可能是有意清空。
        runCatching {
            var changed = false
            if (SECTION_CONTENT_ROOT !in seenSections) {
                contentRootPkgs.add(DEFAULT_EXEMPT_PKG)
                changed = true
            }
            if (SECTION_DIAG_ROOTS !in seenSections) {
                diagRoots.add("/data/user/0/${VirtualConstants.HOST_PACKAGE}/files/")
                changed = true
            }
            if (changed) {
                storeFile = f
                f.writeText(render())
            }
        }
        loaded = true
    }

    fun isLoaded(): Boolean = loaded

    fun isGuestExempt(packageName: String): Boolean =
        exemptPkgs.contains(packageName) || tierOf(packageName).let { it == TIER_ISOLATE || it == TIER_CONTENT }

    fun exemptList(): List<String> = exemptPkgs.sorted()

    fun setGuestExempt(packageName: String, exempt: Boolean): Boolean {
        val changed = if (exempt) exemptPkgs.add(packageName) else exemptPkgs.remove(packageName)
        if (changed) persist()
        return changed
    }

    /** 是否在欺骗名单里（未加载时由 [VirtualConstants.isPathFidelityGuest] 回落内置默认）。 */
    fun isSpoofListed(packageName: String): Boolean =
        spoofPkgs.contains(packageName) || tierOf(packageName) == TIER_FULL

    fun spoofList(): List<String> = spoofPkgs.sorted()

    fun setSpoofListed(packageName: String, listed: Boolean): Boolean {
        val changed = if (listed) spoofPkgs.add(packageName) else spoofPkgs.remove(packageName)
        if (changed) persist()
        return changed
    }

    // ---------------- 层级档位（配置预设） ----------------

    /** 完全默认：不豁免、不欺骗、不外部化。 */
    const val TIER_BARE = "bare"

    /** 只隔离：不做形态欺骗（路径用沙箱真路径），但保留隔离。 */
    const val TIER_ISOLATE = "isolate"

    /**
     * 内容目录外部化：`getFilesDir()`/`getExternalFilesDir()` 返回 `vsandbox/<pkg>/…`。
     *
     * 面向 **WebView 及类似"暂时无法被容器 hook"的消费者**：它们要求路径真实可读且不含宿主包名。
     * 注意：**不自动打开 L5 库白名单**（实测 G3 单库 patch 会让 via 崩在 fontDirectory），
     * 等"最小一致集"问题解决后再由本档位选择性开启。
     */
    const val TIER_CONTENT = "content"

    /** 反双开 + 合成路径（实验档位）。 */
    const val TIER_FULL = "full"

    val TIERS: Set<String> = setOf(TIER_BARE, TIER_ISOLATE, TIER_CONTENT, TIER_FULL)

    /** 该包的档位；未配置 => bare（等价历史行为）。 */
    fun tierOf(packageName: String): String = tierByPkg[packageName] ?: TIER_BARE

    fun tierList(): List<Pair<String, String>> =
        tierByPkg.entries.map { it.key to it.value }.sortedBy { it.first }

    /** 设置档位；`bare` 等价删除。返回是否变化。 */
    fun setTier(packageName: String, tier: String): Boolean {
        val t = tier.lowercase()
        if (!TIERS.contains(t)) return false
        val old = tierByPkg[packageName]
        if (t == TIER_BARE) tierByPkg.remove(packageName) else tierByPkg[packageName] = t
        val changed = old != (if (t == TIER_BARE) null else t)
        if (changed) persist()
        return changed
    }

    /** 诊断路径前缀（永不翻译）。默认只有容器自身的 files 目录。 */
    fun diagRootList(): List<String> = diagRoots.toList()

    /** 诊断前缀的 CSV 形态（供 JNI 下发）。 */
    fun diagRootsCsv(): String = diagRoots.joinToString(",")

    /**
     * 校验前缀是否合法：必须以 '/' 结尾，且不能是 guest 数据形状。
     * @return null 表示合法，否则返回拒绝原因。
     */
    fun rejectDiagRoot(root: String): String? = when {
        !root.endsWith("/") -> "必须以 '/' 结尾"
        !root.startsWith("/") -> "必须是绝对路径"
        root.contains("/Android/data/") -> "不得包含 Android/data/（guest 数据区）"
        root.contains("/virtual/data/") -> "不得包含 virtual/data/（guest 实例沙箱）"
        else -> null
    }

    fun addDiagRoot(root: String): Boolean {
        if (rejectDiagRoot(root) != null) return false
        if (diagRoots.contains(root)) return false
        if (diagRoots.size >= MAX_DIAG_ROOTS) return false
        diagRoots.add(root)
        persist()
        return true
    }

    fun removeDiagRoot(root: String): Boolean {
        val changed = diagRoots.remove(root)
        if (changed) persist()
        return changed
    }

    /** 该 guest 的内容目录是否外部化（B 态）。 */
    fun isExternalContentListed(packageName: String): Boolean =
        contentRootPkgs.contains(packageName) || tierOf(packageName) == TIER_CONTENT

    fun externalContentList(): List<String> = contentRootPkgs.sorted()

    fun setExternalContentListed(packageName: String, listed: Boolean): Boolean {
        val changed = if (listed) contentRootPkgs.add(packageName) else contentRootPkgs.remove(packageName)
        if (changed) persist()
        return changed
    }

    fun isKindEnabled(kindName: String): Boolean = !kindOff.contains(kindName)

    fun setKindEnabled(kindName: String, enabled: Boolean): Boolean {
        val changed = if (enabled) kindOff.remove(kindName) else kindOff.add(kindName)
        if (changed) persist()
        return changed
    }

    /** 把当前内存状态写回文件（保持人类可读格式）。 */
    @Synchronized
    fun persist() {
        val f = storeFile ?: return
        try {
            f.writeText(render())
        } catch (t: Throwable) {
            // 写失败不影响内存态；下次启动会回落到文件里的旧值
        }
    }

    private fun render(): String = buildString {
        appendLine("# 路径欺骗配置 —— 改完需重启容器/guest 生效")
        appendLine("# 说明见 docs/设计/设计-澄清-欺骗与隔离与合成路径.md")
        appendLine()
        appendLine("[${SECTION_EXEMPT}]")
        appendLine("# 这些包不做任何路径形态欺骗（不产生合成路径），但仍隔离到沙箱")
        appendLine("# 每行一个包名")
        exemptPkgs.sorted().forEach { appendLine(it) }
        appendLine()
        appendLine("[${SECTION_SPOOF}]")
        appendLine("# 允许产生合成路径的包（反双开）；不在本段也不在豁免段 = 直接用沙箱路径")
        appendLine("# 每行一个包名；与豁免名单冲突时豁免优先")
        spoofPkgs.sorted().forEach { appendLine(it) }
        appendLine()
        appendLine("[${SECTION_CONTENT_ROOT}]")
        appendLine("# 这些 guest 的内容目录外部化为 /storage/emulated/0/vsandbox/<pkg>/（真实可读、不含宿主包名）")
        appendLine("# 只影响 files/cache/external_*；databases/code_cache 仍在内部。每行一个包名")
        contentRootPkgs.sorted().forEach { appendLine(it) }
        appendLine()
        appendLine("[${SECTION_DIAG_ROOTS}]")
        appendLine("# 这些前缀的路径**永不翻译**（诊断日志专用，优先级高于任何规则）")
        appendLine("# 必须以 / 结尾；不得包含 Android/data/ 或 virtual/data/（guest 数据区）。每行一个")
        diagRoots.forEach { appendLine(it) }
        appendLine()
        appendLine("[${SECTION_TIERS}]")
        appendLine("# 一个包一个档位（配置预设）；未列出的包 = bare（等价历史行为）")
        appendLine("# bare=不豁免不欺骗  isolate=只隔离  content=内容目录外部化(WebView类)  full=反双开+合成路径")
        tierByPkg.entries.sortedBy { it.key }.forEach { appendLine("${it.key}=${it.value}") }
        appendLine()
        appendLine("[${SECTION_KINDS}]")
        appendLine("# 缺省 = on；off = 该族不产生合成路径（但规则仍注册，隔离不受影响）")
        appendLine("# 可选值：on / off")
        for (kind in KNOWN_KINDS) {
            appendLine("$kind=${if (isKindEnabled(kind)) "on" else "off"}")
        }
    }

    private fun writeTemplate(f: File) {
        // 首次生成：via 进豁免名单（不欺骗、只隔离）；CM 进欺骗名单（反双开定向目标）。
        // 两者都只是**默认值**，运行时改本文件或走 CmdReceiver 即可，不需要改代码。
        exemptPkgs.add(DEFAULT_EXEMPT_PKG)
        spoofPkgs.add(VirtualConstants.CM_PACKAGE)
        // B 态默认：via 的内容目录外部化（WebView 需要真实可读、不含宿主包名的路径）
        contentRootPkgs.add(DEFAULT_EXEMPT_PKG)
        // 诊断路径默认值：容器自己的 files 目录（不含 guest 数据形状）
        diagRoots.add("/data/user/0/${VirtualConstants.HOST_PACKAGE}/files/")
        storeFile = f
        try {
            f.parentFile?.mkdirs()
            f.writeText(render())
        } catch (t: Throwable) {
            // 生成失败也保留内存态
        }
    }

    /** 诊断前缀上限（与 native 侧 kMaxRoots 一致）。 */
    const val MAX_DIAG_ROOTS = 8

    /** 默认豁免包：via 依赖 WebView 加载本地 HTML，任何假路径都会让它读不到。 */
    const val DEFAULT_EXEMPT_PKG = "mark.via"

    /** 路径族清单：由枚举派生，避免与 [PathKind] 两处维护。 */
    private val KNOWN_KINDS: List<String> = PathKind.entries.map { it.name }
}
