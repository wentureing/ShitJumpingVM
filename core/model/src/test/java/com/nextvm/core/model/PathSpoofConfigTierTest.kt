package com.nextvm.core.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * 固定"层级档位"的语义：
 *  - 未配置 => bare（等价历史行为，零迁移）
 *  - 档位与显式名单**叠加**（显式优先）
 *  - 每个档位的展开结果逐一断言（避免"配了档位但某维度没生效"）
 *
 * 说明见 docs/设计/设计-白名单分级与hook生效矩阵.md
 */
class PathSpoofConfigTierTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun freshLoad(): java.io.File {
        val dir = tmp.newFolder("cfg")
        PathSpoofConfig.load(dir)
        return dir
    }

    @Test
    fun `未配置档位时等价历史行为`() {
        freshLoad()
        assertEquals(PathSpoofConfig.TIER_BARE, PathSpoofConfig.tierOf("com.example.a"))
        // bare 不做任何事；但默认模板里的 via 仍在豁免+内容名单里（那是历史默认）
        assertTrue(PathSpoofConfig.isGuestExempt("com.example.a").not())
        assertFalse(PathSpoofConfig.isExternalContentListed("com.example.a"))
    }

    @Test
    fun `isolate 档位：豁免成立_不欺骗_不外部化`() {
        freshLoad()
        assertTrue(PathSpoofConfig.setTier("com.example.iso", PathSpoofConfig.TIER_ISOLATE))
        assertTrue(PathSpoofConfig.isGuestExempt("com.example.iso"))
        assertFalse(PathSpoofConfig.isSpoofListed("com.example.iso"))
        assertFalse(PathSpoofConfig.isExternalContentListed("com.example.iso"))
    }

    @Test
    fun `content 档位：豁免+外部化_不欺骗`() {
        freshLoad()
        assertTrue(PathSpoofConfig.setTier("com.example.content", PathSpoofConfig.TIER_CONTENT))
        assertTrue(PathSpoofConfig.isGuestExempt("com.example.content"))
        assertTrue(PathSpoofConfig.isExternalContentListed("com.example.content"))
        assertFalse(PathSpoofConfig.isSpoofListed("com.example.content"))
    }

    @Test
    fun `full 档位：欺骗成立_不豁免_不外部化`() {
        freshLoad()
        assertTrue(PathSpoofConfig.setTier("com.example.full", PathSpoofConfig.TIER_FULL))
        assertTrue(PathSpoofConfig.isSpoofListed("com.example.full"))
        assertFalse(PathSpoofConfig.isExternalContentListed("com.example.full"))
        // full 不自动豁免（它是"欺骗"档位）
        assertFalse(PathSpoofConfig.isGuestExempt("com.example.full"))
    }

    @Test
    fun `档位持久化且可回退到 bare`() {
        val dir = freshLoad()
        PathSpoofConfig.setTier("com.example.p", PathSpoofConfig.TIER_CONTENT)

        PathSpoofConfig.load(dir)
        assertEquals(PathSpoofConfig.TIER_CONTENT, PathSpoofConfig.tierOf("com.example.p"))

        assertTrue(PathSpoofConfig.setTier("com.example.p", PathSpoofConfig.TIER_BARE))
        PathSpoofConfig.load(dir)
        assertEquals(PathSpoofConfig.TIER_BARE, PathSpoofConfig.tierOf("com.example.p"))
        assertFalse(PathSpoofConfig.isExternalContentListed("com.example.p"))
    }

    @Test
    fun `非法档位被拒`() {
        freshLoad()
        assertFalse(PathSpoofConfig.setTier("com.example.x", "totally-not-a-tier"))
        assertEquals(PathSpoofConfig.TIER_BARE, PathSpoofConfig.tierOf("com.example.x"))
    }

    @Test
    fun `档位与显式名单叠加_显式优先不互斥`() {
        freshLoad()
        // 显式把包加进"欺骗名单"，同时档位设为 isolate
        assertTrue(PathSpoofConfig.setSpoofListed("com.example.mix", true))
        PathSpoofConfig.setTier("com.example.mix", PathSpoofConfig.TIER_ISOLATE)
        // 两个维度都成立（isSpoofListed 由显式名单成立，isGuestExempt 由档位成立）
        assertTrue(PathSpoofConfig.isSpoofListed("com.example.mix"))
        assertTrue(PathSpoofConfig.isGuestExempt("com.example.mix"))
    }

    @Test
    fun `via 模板默认与 content 档位等价`() {
        freshLoad()
        // 模板把 via 放进豁免+内容名单（历史默认）
        assertTrue(PathSpoofConfig.isGuestExempt("mark.via"))
        assertTrue(PathSpoofConfig.isExternalContentListed("mark.via"))
        // 若改成 content 档位，结果完全相同（说明迁移无行为变化）
        PathSpoofConfig.setTier("mark.via", PathSpoofConfig.TIER_CONTENT)
        assertTrue(PathSpoofConfig.isGuestExempt("mark.via"))
        assertTrue(PathSpoofConfig.isExternalContentListed("mark.via"))
    }
}
