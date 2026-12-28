package com.dsh.secmonitor

import com.dsh.secmonitor.core.BootloaderClassifier
import com.dsh.secmonitor.core.BootloaderStateParser
import com.dsh.secmonitor.core.EnvCheckResult
import com.dsh.secmonitor.core.EnvCheckStatus
import com.dsh.secmonitor.core.EnvCheckStrength
import com.dsh.secmonitor.core.EnvironmentAssessmentEvaluator
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.RootCheckStatus
import com.dsh.secmonitor.core.RootCheckStrength
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 虚拟化环境判定 + Bootloader 锁状态的单元测试。
 *
 * 重点仍然是「不谎报」：
 * - 未检测到虚拟化特征必须是灰色未知；
 * - Bootloader 读不到时必须记为「无法检查」，不能当成「未发现」；
 * - 已解锁 / 自定义密钥 / 已验证三种状态要分别落到正确的强度。
 */
class EnvironmentAndBootloaderTest {

    // ---------------- 虚拟化环境 ----------------

    private fun env(
        id: String,
        status: EnvCheckStatus,
        strength: EnvCheckStrength = EnvCheckStrength.STRONG
    ) = EnvCheckResult(
        id = id,
        title = id,
        status = status,
        strength = strength,
        evidence = "evidence",
        implementation = "impl"
    )

    @Test
    fun strongHitMeansVirtualizedButNotAttack() {
        val result = EnvironmentAssessmentEvaluator.evaluate(
            listOf(
                env("qemu", EnvCheckStatus.HIT),
                env("sensors", EnvCheckStatus.CLEAR, EnvCheckStrength.MEDIUM)
            )
        )
        assertEquals(RiskLevel.POTENTIAL, result.level)
        assertEquals(1, result.strongHits)
        assertTrue("必须说明这不是攻击", result.detail.contains("本身不是攻击"))
    }

    @Test
    fun onlyMediumHitsIsNotice() {
        val result = EnvironmentAssessmentEvaluator.evaluate(
            listOf(
                env("abi", EnvCheckStatus.HIT, EnvCheckStrength.MEDIUM),
                env("qemu", EnvCheckStatus.CLEAR)
            )
        )
        assertEquals(RiskLevel.NOTICE, result.level)
        assertTrue(result.detail.contains("不直接判定为虚拟机"))
    }

    @Test
    fun noHitIsGreyNotSafe() {
        val result = EnvironmentAssessmentEvaluator.evaluate(
            listOf(env("qemu", EnvCheckStatus.CLEAR), env("build", EnvCheckStatus.CLEAR))
        )
        assertEquals(RiskLevel.UNKNOWN, result.level)
        assertTrue("必须说明不等于物理机", result.detail.contains("不等于"))
        assertTrue("必须说明为何灰色", result.detail.contains("灰色"))
    }

    @Test
    fun unavailableIsCountedSeparately() {
        val result = EnvironmentAssessmentEvaluator.evaluate(
            listOf(
                env("proc", EnvCheckStatus.UNAVAILABLE),
                env("qemu", EnvCheckStatus.CLEAR)
            )
        )
        assertEquals(RiskLevel.UNKNOWN, result.level)
        assertEquals(1, result.unavailable)
        assertTrue(result.detail.contains("覆盖不完整"))
    }

    @Test
    fun emptyEnvironmentResultsAreUnknown() {
        val result = EnvironmentAssessmentEvaluator.evaluate(emptyList())
        assertEquals(RiskLevel.UNKNOWN, result.level)
        assertEquals("尚未执行虚拟化环境检测", result.title)
    }

    // ---------------- Bootloader ----------------

    @Test
    fun parsesCmdlineStyle() {
        val kv = BootloaderStateParser.parseKeyValues(
            "console=ttyMSM0 androidboot.flash.locked=1 androidboot.verifiedbootstate=green androidboot.veritymode=enforcing"
        )
        assertEquals("1", kv["flash.locked"])
        assertEquals("green", kv["verifiedbootstate"])
        assertEquals("enforcing", kv["veritymode"])
    }

    @Test
    fun parsesBootconfigStyle() {
        val kv = BootloaderStateParser.parseKeyValues(
            "androidboot.flash.locked = 0\nandroidboot.verifiedbootstate = orange\n"
        )
        assertEquals("0", kv["flash.locked"])
        assertEquals("orange", kv["verifiedbootstate"])
    }

    @Test
    fun unlockedBootloaderIsStrongHit() {
        val info = BootloaderStateParser.from(
            "androidboot.flash.locked=0 androidboot.verifiedbootstate=orange",
            "/proc/cmdline"
        )
        val result = BootloaderClassifier.assess(info)
        assertEquals(RootCheckStatus.HIT, result.status)
        assertEquals(RootCheckStrength.STRONG, result.strength)
        assertTrue(result.evidence.contains("已解锁"))
    }

    @Test
    fun customKeyYellowIsMediumHit() {
        val info = BootloaderStateParser.from(
            "androidboot.flash.locked=1 androidboot.verifiedbootstate=yellow",
            "/proc/cmdline"
        )
        val result = BootloaderClassifier.assess(info)
        assertEquals(RootCheckStatus.HIT, result.status)
        assertEquals(RootCheckStrength.MEDIUM, result.strength)
    }

    @Test
    fun lockedGreenIsClear() {
        val info = BootloaderStateParser.from(
            "androidboot.flash.locked=1 androidboot.verifiedbootstate=green",
            "/proc/cmdline"
        )
        val result = BootloaderClassifier.assess(info)
        assertEquals(RootCheckStatus.CLEAR, result.status)
        assertTrue(result.evidence.contains("green"))
    }

    @Test
    fun unreadableBootloaderIsUnavailableNotClear() {
        val info = BootloaderStateParser.from("", "")
        val result = BootloaderClassifier.assess(info)
        assertEquals("读不到时必须记为无法检查", RootCheckStatus.UNAVAILABLE, result.status)
        assertTrue(result.evidence.contains("不能当作"))
    }

    @Test
    fun insufficientValuesAreUnavailable() {
        // 只有 veritymode、没有锁与验证启动状态 → 不足以判断
        val info = BootloaderStateParser.from("androidboot.veritymode=enforcing", "/proc/cmdline")
        val result = BootloaderClassifier.assess(info)
        assertEquals(RootCheckStatus.UNAVAILABLE, result.status)
    }

    @Test
    fun describeIncludesRawValues() {
        val info = BootloaderStateParser.from(
            "androidboot.flash.locked=1 androidboot.verifiedbootstate=green",
            "/proc/cmdline"
        )
        val text = BootloaderStateParser.describe(info)
        assertTrue(text.contains("/proc/cmdline"))
        assertTrue(text.contains("green"))
        assertTrue(text.contains("已锁定"))
    }
}
