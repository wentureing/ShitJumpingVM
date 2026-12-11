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
    fun `A1 process 包不得依赖 engine 包`() {
        val bad = offenders(
            "com.nextvm.core.virtualization.process",
            "com.nextvm.core.virtualization.engine",
        )
        assertTrue("process -> engine 出现反向依赖：$bad", bad.isEmpty())
    }

    @Test
    fun `A2 diag 包不得依赖 engine 包`() {
        val bad = offenders(
            "com.nextvm.core.virtualization.diag",
            "com.nextvm.core.virtualization.engine",
        )
        assertTrue("diag -> engine 出现反向依赖：$bad", bad.isEmpty())
    }

    @Test
    fun `A3 engine 包不得依赖 ui 包`() {
        val bad = offenders(
            "com.nextvm.core.virtualization.engine",
            "com.nextvm.core.virtualization.ui",
        )
        assertTrue("engine -> ui 出现反向依赖：$bad", bad.isEmpty())
    }
}
