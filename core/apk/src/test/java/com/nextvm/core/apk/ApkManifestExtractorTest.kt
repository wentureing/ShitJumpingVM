package com.nextvm.core.apk

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * 固定 [ApkManifestExtractor.resolveComponentName] 的补全规则。
 *
 * 这个函数原先在两处各有一份（`ApkParser.resolveComponentName` 与
 * `PackageManagerProxy.resolveClassName`），R2′-3a 合并到 `core:apk` 后由这里锁定行为。
 */
class ApkManifestExtractorTest {

    @Test
    fun `相对名以点开头 补全为包名加名字`() {
        assertEquals(
            "com.example.app.MainActivity",
            ApkManifestExtractor.resolveComponentName("com.example.app", ".MainActivity")
        )
    }

    @Test
    fun `短名不含点 补全为包名加点加名字`() {
        assertEquals(
            "com.example.app.MainActivity",
            ApkManifestExtractor.resolveComponentName("com.example.app", "MainActivity")
        )
    }

    @Test
    fun `全限定名原样返回`() {
        assertEquals(
            "other.pkg.Cls",
            ApkManifestExtractor.resolveComponentName("com.example.app", "other.pkg.Cls")
        )
    }

    @Test
    fun `包名为 null 时原样返回名字`() {
        // 清单里 application 的 name 可能在 package 属性之前被读到（极少数畸形 APK），
        // 此时不能拼出 "null.Foo"，要原样带回。
        assertEquals("Foo", ApkManifestExtractor.resolveComponentName(null, "Foo"))
        assertEquals(".Foo", ApkManifestExtractor.resolveComponentName(null, ".Foo"))
    }

    @Test
    fun `空名字原样返回 不拼出尾点`() {
        // 上游两份实现都会把空名拼成 "com.example.app."（垃圾值）；
        // R2′-3a 合并时收口：空名字/空包名一律原样返回。
        assertEquals("", ApkManifestExtractor.resolveComponentName("com.example.app", ""))
    }

    @Test
    fun `空包名时原样返回名字`() {
        assertEquals("Foo", ApkManifestExtractor.resolveComponentName("", "Foo"))
        assertEquals(".Foo", ApkManifestExtractor.resolveComponentName("", ".Foo"))
    }

    @Test
    fun `名字只含点 仍按相对名处理`() {
        // "." 以点开头 -> 拼成包名 + "."（畸形输入，但不能崩、不能变成别的东西）
        assertEquals("com.example.app.", ApkManifestExtractor.resolveComponentName("com.example.app", "."))
    }
}
