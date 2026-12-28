package com.dsh.secmonitor

import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.RootAssessmentEvaluator
import com.dsh.secmonitor.core.RootCheckGroup
import com.dsh.secmonitor.core.RootCheckResult
import com.dsh.secmonitor.core.RootCheckStatus
import com.dsh.secmonitor.core.RootCheckStrength
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Root 结论判定的单元测试。
 *
 * 重点验证「不谎报」：
 * - 未检测到必须落到灰色未知，且文案要写明「不等于未被 root」；
 * - 无法执行的检查不能被当作「未发现」；
 * - 运行时完整性（调试器 / ADB）不得参与 root 结论。
 */
class RootAssessmentEvaluatorTest {

    private fun check(
        id: String,
        status: RootCheckStatus,
        strength: RootCheckStrength = RootCheckStrength.STRONG,
        group: RootCheckGroup = RootCheckGroup.ROOT
    ) = RootCheckResult(
        id = id,
        title = id,
        group = group,
        status = status,
        strength = strength,
        evidence = "evidence",
        implementation = "impl"
    )

    @Test
    fun strongHitIsHighRisk() {
        val result = RootAssessmentEvaluator.evaluate(
            listOf(
                check("su", RootCheckStatus.HIT, RootCheckStrength.STRONG),
                check("busybox", RootCheckStatus.CLEAR, RootCheckStrength.WEAK)
            )
        )
        assertEquals(RiskLevel.HIGH, result.level)
        assertEquals(1, result.strongHits)
        assertTrue(result.detail.contains("并不必然代表设备被恶意利用"))
    }

    @Test
    fun mediumHitIsPotentialNotHigh() {
        val result = RootAssessmentEvaluator.evaluate(
            listOf(
                check("root_apps", RootCheckStatus.HIT, RootCheckStrength.MEDIUM),
                check("su", RootCheckStatus.CLEAR, RootCheckStrength.STRONG)
            )
        )
        assertEquals(RiskLevel.POTENTIAL, result.level)
        assertEquals(0, result.strongHits)
        assertTrue(result.detail.contains("无法据此确认设备已被 root"))
    }

    @Test
    fun weakHitIsPotential() {
        val result = RootAssessmentEvaluator.evaluate(
            listOf(check("busybox", RootCheckStatus.HIT, RootCheckStrength.WEAK))
        )
        assertEquals(RiskLevel.POTENTIAL, result.level)
    }

    @Test
    fun noHitIsGreyUnknownAndSaysSo() {
        val result = RootAssessmentEvaluator.evaluate(
            listOf(
                check("su", RootCheckStatus.CLEAR),
                check("test_keys", RootCheckStatus.CLEAR)
            )
        )
        assertEquals("未检测到 root 迹象", result.title)
        assertEquals(RiskLevel.UNKNOWN, result.level)
        assertTrue("必须说明不等于未被 root", result.detail.contains("不等于"))
        assertTrue("必须说明为何显示灰色", result.detail.contains("灰色"))
        assertTrue("必须提到隐藏手段", result.detail.contains("Zygisk"))
    }

    @Test
    fun unavailableIsNotCountedAsClear() {
        val result = RootAssessmentEvaluator.evaluate(
            listOf(
                check("native", RootCheckStatus.UNAVAILABLE),
                check("su", RootCheckStatus.CLEAR)
            )
        )
        assertEquals(RiskLevel.UNKNOWN, result.level)
        assertEquals(1, result.unavailable)
        assertTrue("必须提示覆盖不完整", result.detail.contains("覆盖并不完整"))
    }

    @Test
    fun emptyResultsAreUnknownWithoutJudgement() {
        val result = RootAssessmentEvaluator.evaluate(emptyList())
        assertEquals(RiskLevel.UNKNOWN, result.level)
        assertEquals("尚未执行 root 检测", result.title)
        assertEquals(0, result.checkedCount)
    }

    @Test
    fun runtimeGroupDoesNotAffectRootVerdict() {
        val result = RootAssessmentEvaluator.evaluate(
            listOf(
                check("su", RootCheckStatus.CLEAR),
                check("debugger", RootCheckStatus.HIT, RootCheckStrength.STRONG, RootCheckGroup.RUNTIME)
            )
        )
        assertEquals("运行时命中不能把结论推成高风险", RiskLevel.UNKNOWN, result.level)
        assertEquals(0, result.strongHits)
    }

    @Test
    fun runtimeHitsAreReportedSeparately() {
        val results = listOf(
            check("su", RootCheckStatus.CLEAR),
            check("debugger", RootCheckStatus.HIT, RootCheckStrength.STRONG, RootCheckGroup.RUNTIME),
            check("adb", RootCheckStatus.CLEAR, RootCheckStrength.INFO, RootCheckGroup.RUNTIME)
        )
        val hits = RootAssessmentEvaluator.runtimeHits(results)
        assertEquals(1, hits.size)
        assertEquals("debugger", hits.first().id)
    }
}
