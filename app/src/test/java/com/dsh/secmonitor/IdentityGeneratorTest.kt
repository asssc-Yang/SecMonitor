package com.dsh.secmonitor

import com.dsh.secmonitor.core.IdentityGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/**
 * 身份方案生成与校验的单元测试。
 *
 * 这些规则同时被 PowerShell 脚本使用，二者保持一致，避免「应用里说合法、脚本却拒绝」。
 */
class IdentityGeneratorTest {

    @Test
    fun randomSuffixUsesOnlyLowercaseAndDigits() {
        val random = Random(42)
        repeat(50) {
            val suffix = IdentityGenerator.randomSuffix(random)
            assertEquals(IdentityGenerator.DEFAULT_SUFFIX_LENGTH, suffix.length)
            assertTrue("只允许小写字母与数字：" + suffix, suffix.all { it in 'a'..'z' || it in '0'..'9' })
            // applicationId 的每段都必须是合法 Java 标识符，不能以数字开头
            assertTrue("后缀必须以字母开头：" + suffix, suffix[0] in 'a'..'z')
        }
    }

    @Test
    fun randomPackageNameKeepsBasePrefix() {
        val name = IdentityGenerator.randomPackageName(Random(7))
        assertTrue(name.startsWith(IdentityGenerator.DEFAULT_BASE_PACKAGE + "."))
        assertTrue(IdentityGenerator.validatePackageName(name).valid)
    }

    @Test
    fun randomAliasAndPasswordAreSafe() {
        val random = Random(9)
        assertTrue(IdentityGenerator.randomAlias(random).startsWith("id"))
        val password = IdentityGenerator.randomPassword(random)
        assertTrue(password.length >= 12)
        assertTrue(password.all { it.isLetterOrDigit() })
    }

    @Test
    fun acceptsValidPackageNames() {
        listOf(
            "com.dsh.secmonitor.k7f2m9",
            "com.example.app",
            "a.b",
            "com.example.app_2",
            "Com.Example.App"
        ).forEach { name ->
            assertTrue("应接受：" + name, IdentityGenerator.validatePackageName(name).valid)
        }
    }

    @Test
    fun rejectsInvalidPackageNames() {
        listOf(
            "",
            "nodot",
            "com..double",
            ".com.leading",
            "com.trailing.",
            "com.1digit",
            "com.example-app",
            "com.example.app!",
            "java.example.app"
        ).forEach { name ->
            assertFalse("应拒绝：" + name, IdentityGenerator.validatePackageName(name).valid)
        }
    }

    @Test
    fun rejectsTooLongPackageName() {
        val tooLong = "com." + "a".repeat(120)
        assertFalse(IdentityGenerator.validatePackageName(tooLong).valid)
    }

    @Test
    fun validationMessageIsInformative() {
        val result = IdentityGenerator.validatePackageName("nodot")
        assertFalse(result.valid)
        assertTrue(result.message.contains("两段"))
    }
}
