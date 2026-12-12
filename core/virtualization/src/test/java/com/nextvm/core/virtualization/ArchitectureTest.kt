package com.nextvm.core.virtualization

import com.lemonappdev.konsist.api.Konsist
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 包级架构断言（规则 24）：把"依赖方向"从人工 review 变成 CI 红。
 *
 * 与 `tools/metrics/module-deps.mjs` 互补：那个查**模块**级（core:a → core:b），
 * 这里查**包**级（`process` → `engine` 这种同模块内的反向依赖）。
 */
class ArchitectureTest {

    private val scope = Konsist.scopeFromModule("core/virtualization")

    /** 找 fromPkg 里 import 了 toPkg 的文件。 */
    private fun offenders(fromPkg: String, toPkg: String): List<String> =
        scope.files
            .filter { it.packagee?.name?.startsWith(fromPkg) == true }
            .flatMap { file ->
                file.imports
                    .filter { it.name.startsWith(toPkg) }
                    .map { "${file.name} -> ${it.name}" }
            }

    @Test
    fun `A1 process 包不得依赖门面 VirtualEngine`() {
        val bad = offenders(
            "com.nextvm.core.virtualization.process",
            "com.nextvm.core.virtualization.VirtualEngine",
        )
        assertTrue("process -> VirtualEngine 出现反向依赖：$bad", bad.isEmpty())
    }

    @Test
    fun `A2 diagnostics 包不得依赖门面 VirtualEngine`() {
        val bad = offenders(
            "com.nextvm.core.virtualization.diagnostics",
            "com.nextvm.core.virtualization.VirtualEngine",
        )
        assertTrue("diagnostics -> VirtualEngine 出现反向依赖：$bad", bad.isEmpty())
    }

    @Test
    fun `A3 底层状态包不得依赖 orchestration`() {
        // process / stubpool / guestclassloader 是"状态与基础设施"，不该反向依赖编排层
        val bad = offenders("com.nextvm.core.virtualization.process", "com.nextvm.core.virtualization.orchestration") +
            offenders("com.nextvm.core.virtualization.stubpool", "com.nextvm.core.virtualization.orchestration") +
            offenders("com.nextvm.core.virtualization.guestclassloader", "com.nextvm.core.virtualization.orchestration")
        assertTrue("底层 -> orchestration 出现反向依赖：$bad", bad.isEmpty())
    }

    @Test
    fun `A4 guestapp 不得依赖门面 VirtualEngine`() {
        // guestapp 是 bind 期的实现层；依赖门面就等于把"VAM 只被引擎调用"倒过来
        val bad = offenders(
            "com.nextvm.core.virtualization.guestapp",
            "com.nextvm.core.virtualization.VirtualEngine",
        )
        assertTrue("guestapp -> VirtualEngine 出现反向依赖：$bad", bad.isEmpty())
    }
}
