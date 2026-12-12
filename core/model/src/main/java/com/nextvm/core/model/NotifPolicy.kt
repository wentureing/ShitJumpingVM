package com.nextvm.core.model

import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * 系统服务代理策略：按 `全局 / 配置组 / 应用单独` 三级配置决定"转发还是本地拒绝"。
 *
 * 持久化在 `<containerDataDir>/files/service_policy.conf`，行式 `key=value` + `[节]` + `#` 注释，
 * 可被 CmdReceiver 增删。**不实时生效**：`load()` 在 bind 时调一次，改完需重启 guest。
 *
 * 镜像文档：`docs/代码镜像/core/model/NotifPolicy.md`
 * 设计：`docs/设计/设计-系统服务代理的欺骗策略.md` §1
 */
object NotifPolicy {

    const val FILE_NAME = "service_policy.conf"

    /** 转发给系统（用宿主身份）。 */
    const val MODE_FORWARD = "forward"

    /** 本地拒绝：不转发，按返回类型答默认值（primitive 绝不 null）。 */
    const val MODE_BLOCK = "block"

    /** 已知服务名（配置文件的 key；也是查询时的 service 参数）。 */
    const val SERVICE_NOTIFICATION = "notification"
    const val SERVICE_ACCESSIBILITY = "accessibility"
    const val SERVICE_WALLPAPER = "wallpaper"
    const val SERVICE_DEVICE_POLICY = "device_policy"
    const val SERVICE_MEDIA = "media"

    private val KNOWN_SERVICES = listOf(
        SERVICE_NOTIFICATION,
        SERVICE_ACCESSIBILITY,
        SERVICE_WALLPAPER,
        SERVICE_DEVICE_POLICY,
        SERVICE_MEDIA,
    )

    /**
     * 内置默认（配置文件缺节时用）。
     *
     * 依据 `docs/设计/设计-系统服务代理的欺骗策略.md`：
     * 通知默认转发（多数用户要通知）；无障碍/壁纸/DevicePolicy 默认拒绝（guest 正常使用不需要）；
     * 媒体默认转发（createSession 不转发则播放器用不了）。
     */
    private fun builtinDefault(service: String): String = when (service) {
        SERVICE_NOTIFICATION -> MODE_FORWARD
        SERVICE_ACCESSIBILITY -> MODE_BLOCK
        SERVICE_WALLPAPER -> MODE_BLOCK
        SERVICE_DEVICE_POLICY -> MODE_BLOCK
        SERVICE_MEDIA -> MODE_FORWARD
        else -> MODE_FORWARD
    }

    /** 全局层：service -> mode。缺省时查 [builtinDefault]。 */
    private val globalModes = ConcurrentHashMap<String, String>()

    /** 配置组：组名 -> (包名集合, service -> mode)。 */
    private class GroupPolicy {
        val packages = ConcurrentHashMap.newKeySet<String>()
        val modes = ConcurrentHashMap<String, String>()
    }

    private val groups = ConcurrentHashMap<String, GroupPolicy>()

    /** 应用单独层：包名 -> (service -> mode)。优先级最高。 */
    private val perAppModes = ConcurrentHashMap<String, ConcurrentHashMap<String, String>>()

    @Volatile
    private var storeFile: File? = null

    @Volatile
    private var loaded: Boolean = false

    @Synchronized
    fun load(dir: File) {
        val f = File(dir, FILE_NAME)
        storeFile = f
        globalModes.clear()
        groups.clear()
        perAppModes.clear()
        if (!f.exists()) {
            writeTemplate(f)
            loaded = true
            return
        }
        try {
            var section = ""
            var groupPolicy: GroupPolicy? = null
            var appPkg: String? = null
            for (raw in f.readLines()) {
                val line = raw.substringBefore('#').trim()
                if (line.isEmpty()) continue
                if (line.startsWith("[") && line.endsWith("]")) {
                    val name = line.substring(1, line.length - 1).trim()
                    groupPolicy = null
                    appPkg = null
                    when {
                        name == "全局" -> section = "global"
                        name.startsWith("组-") -> {
                            section = "group"
                            val g = name.removePrefix("组-").trim()
                            if (g.isNotEmpty()) groupPolicy = groups.getOrPut(g) { GroupPolicy() }
                        }
                        name.startsWith("应用-") -> {
                            section = "app"
                            val p = name.removePrefix("应用-").trim()
                            if (p.isNotEmpty()) appPkg = p
                        }
                        else -> section = ""
                    }
                    continue
                }
                val eq = line.indexOf('=')
                if (eq <= 0) continue
                val key = line.substring(0, eq).trim()
                val value = line.substring(eq + 1).trim().lowercase()
                when (section) {
                    "global" -> if (key in KNOWN_SERVICES && isKnownMode(value)) {
                        globalModes[key] = value
                    }
                    "group" -> when {
                        key == "packages" -> value.split(',').map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .forEach { groupPolicy?.packages?.add(it) }
                        key in KNOWN_SERVICES && isKnownMode(value) -> groupPolicy?.modes?.put(key, value)
                    }
                    "app" -> if (appPkg != null && key in KNOWN_SERVICES && isKnownMode(value)) {
                        perAppModes.getOrPut(appPkg!!) { ConcurrentHashMap() }[key] = value
                    }
                }
            }
        } catch (t: Throwable) {
            // 读失败：保持空集合 = 全部用 builtinDefault（与旧行为一致）
        }
        loaded = true
    }

    fun isLoaded(): Boolean = loaded

    private fun isKnownMode(v: String): Boolean = v == MODE_FORWARD || v == MODE_BLOCK

    /**
     * 查某个 guest 在某个服务上生效的模式。
     *
     * 优先级：应用单独 > 配置组 > 全局 > 内置默认。
     */
    fun modeOf(packageName: String, service: String = SERVICE_NOTIFICATION): String =
        modeWithSource(packageName, service).first

    /**
     * 同 [modeOf]，但返回 `(mode, source)`，`source` ∈ `app` / `group:<名>` / `global` / `builtin`。
     *
     * 为什么要 source：改配置没生效时，光看 mode 分不清是"命中全局默认"还是"应用单独没写对"。
     */
    fun modeWithSource(
        packageName: String,
        service: String = SERVICE_NOTIFICATION,
    ): Pair<String, String> {
        perAppModes[packageName]?.get(service)?.let { return it to "app" }
        for ((groupName, policy) in groups) {
            if (policy.packages.contains(packageName)) {
                policy.modes[service]?.let { return it to "group:$groupName" }
            }
        }
        globalModes[service]?.let { return it to "global" }
        return builtinDefault(service) to "builtin"
    }

    fun shouldForward(packageName: String, service: String = SERVICE_NOTIFICATION): Boolean =
        modeOf(packageName, service) == MODE_FORWARD

    // ---------------- 运行时修改（CmdReceiver 用） ----------------

    fun setPerApp(packageName: String, service: String, mode: String): Boolean {
        if (!isKnownMode(mode)) return false
        perAppModes.getOrPut(packageName) { ConcurrentHashMap() }[service] = mode
        persist()
        return true
    }

    fun clearPerApp(packageName: String, service: String): Boolean {
        val m = perAppModes[packageName] ?: return false
        val removed = m.remove(service) != null
        if (m.isEmpty()) perAppModes.remove(packageName)
        if (removed) persist()
        return removed
    }

    fun setGlobal(service: String, mode: String): Boolean {
        if (!isKnownMode(mode)) return false
        globalModes[service] = mode
        persist()
        return true
    }

    fun setGroup(name: String, service: String, mode: String, packages: List<String>? = null): Boolean {
        if (!isKnownMode(mode)) return false
        val g = groups.getOrPut(name) { GroupPolicy() }
        g.modes[service] = mode
        if (packages != null) {
            g.packages.clear()
            packages.map { it.trim() }.filter { it.isNotEmpty() }.forEach { g.packages.add(it) }
        }
        persist()
        return true
    }

    /** 所有显式配置的只读快照（`CmdReceiver NOTIF_POLICY_LIST` 用）。 */
    fun snapshot(): String = buildString {
        appendLine("global: " + KNOWN_SERVICES.joinToString(", ") {
            "$it=${globalModes[it] ?: "(builtin:${builtinDefault(it)})"}"
        })
        groups.entries.sortedBy { it.key }.forEach { (name, g) ->
            appendLine("group:$name packages=[${g.packages.sorted().joinToString(",")}] modes=" +
                g.modes.entries.sortedBy { it.key }.joinToString(",") { "${it.key}=${it.value}" })
        }
        perAppModes.entries.sortedBy { it.key }.forEach { (packageName, modes) ->
            appendLine("app:$packageName " + modes.entries.sortedBy { it.key }.joinToString(",") { "${it.key}=${it.value}" })
        }
    }

    // ---------------- 持久化 ----------------

    @Synchronized
    fun persist() {
        val f = storeFile ?: return
        try {
            f.writeText(render())
        } catch (t: Throwable) {
            // 写失败不影响内存态；下次启动回落文件里的旧值
        }
    }

    private fun render(): String = buildString {
        appendLine("# 系统服务代理策略 —— 改完需重启 guest 生效")
        appendLine("# 说明见 docs/设计/设计-系统服务代理的欺骗策略.md")
        appendLine("# forward = 转发给系统（用宿主身份）；block = 本地拒绝（不转发，答默认值）")
        appendLine("# 优先级：应用单独 > 配置组 > 全局 > 内置默认")
        appendLine("# 本段留空 = 全部走内置默认（改代码里的 builtinDefault 会立即影响未配置的 guest）")
        appendLine()
        appendLine("[全局]")
        appendLine("# 可配服务：${KNOWN_SERVICES.joinToString(", ")}")
        appendLine("# 内置默认：${KNOWN_SERVICES.joinToString(", ") { "$it=${builtinDefault(it)}" }}")
        globalModes.entries.sortedBy { it.key }.forEach { appendLine("${it.key}=${it.value}") }
        appendLine()
        groups.entries.sortedBy { it.key }.forEach { (name, g) ->
            appendLine("[组-$name]")
            appendLine("packages = ${g.packages.sorted().joinToString(", ")}")
            g.modes.entries.sortedBy { it.key }.forEach { appendLine("${it.key}=${it.value}") }
            appendLine()
        }
        perAppModes.entries.sortedBy { it.key }.forEach { (packageName, modes) ->
            appendLine("[应用-$packageName]")
            modes.entries.sortedBy { it.key }.forEach { appendLine("${it.key}=${it.value}") }
            appendLine()
        }
    }

    /**
     * 首次生成模板：**只写注释与服务清单，不写具体值**。
     *
     * 为什么不能把 [builtinDefault] 落盘：那样以后改代码里的默认值，对已生成的 conf 不生效
     * （用户看到的仍是旧值，且分不清"我配的"还是"代码默认"）。
     * 留空 ⇒ 查询时 `modeWithSource` 回落 `builtin`，语义清晰。
     */
    private fun writeTemplate(f: File) {
        storeFile = f
        try {
            f.parentFile?.mkdirs()
            f.writeText(render())
        } catch (t: Throwable) {
            // 生成失败也保留内存态（全走 builtinDefault）
        }
    }
}
