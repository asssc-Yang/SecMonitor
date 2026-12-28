package com.dsh.secmonitor

import com.dsh.secmonitor.core.ActiveWarning
import com.dsh.secmonitor.core.DetectionScope
import com.dsh.secmonitor.core.EventCategory
import com.dsh.secmonitor.core.FocusState
import com.dsh.secmonitor.core.MonitorState
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.StatusEvaluator
import com.dsh.secmonitor.core.WarningFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 验证全局状态判定的"诚实性"：
 * 未知必须显示为未知（灰色），状态变化不能描述成风险，风险事件必须立即体现在状态栏。
 */
class StatusEvaluatorTest {

    private fun baseState(
        lifecycleReady: Boolean = true,
        inForeground: Boolean = true,
        focus: FocusState = FocusState.FOCUSED,
        guardEnabled: Boolean = false,
        secure: Boolean = false
    ) = MonitorState(
        lifecycleReady = lifecycleReady,
        isInForeground = inForeground,
        focusState = focus,
        guardEnabled = guardEnabled,
        currentWindowSecure = secure
    )

    private fun evaluate(state: MonitorState, warnings: List<ActiveWarning> = emptyList(), hidden: Set<String> = emptySet()) =
        StatusEvaluator.evaluate(state, warnings, hidden, 1_700_000_000_000L)

    @Test
    fun initialStateIsUnknownNotSafe() {
        val result = evaluate(baseState(lifecycleReady = false, inForeground = false, focus = FocusState.UNKNOWN))
        assertEquals(RiskLevel.UNKNOWN, result.level)
    }

    @Test
    fun backgroundIsStatusChangeNotOverlayRisk() {
        val result = evaluate(baseState(inForeground = false, focus = FocusState.UNKNOWN))
        assertEquals(RiskLevel.STATUS, result.level)
        assertEquals("应用不在前台", result.title)
        // 后台状态必须明确排除"悬浮窗"结论，且不得给出红色级别
        assertTrue("后台状态必须明确说明不代表悬浮窗风险", result.detail.contains("不代表"))
        assertTrue("后台状态不能是红色级别", result.level.severity < RiskLevel.POTENTIAL.severity)
    }

    @Test
    fun unknownFocusStaysGrey() {
        val result = evaluate(baseState(focus = FocusState.UNKNOWN))
        assertEquals(RiskLevel.UNKNOWN, result.level)
    }

    @Test
    fun focusLostIsNoticeLevelWithOverlayDisclaimer() {
        val result = evaluate(baseState(focus = FocusState.UNFOCUSED))
        assertEquals(RiskLevel.NOTICE, result.level)
        assertTrue(result.detail.contains("不能"))
    }

    @Test
    fun foregroundFocusedIsNormal() {
        val result = evaluate(baseState())
        assertEquals(RiskLevel.NORMAL, result.level)
        assertEquals("前台正常", result.title)
    }

    @Test
    fun guardEnabledAloneDoesNotClaimAbsoluteSafety() {
        val result = evaluate(baseState(guardEnabled = true, secure = true))
        assertEquals(RiskLevel.NORMAL, result.level)
        assertTrue(result.reason.contains("无法枚举"))
    }

    @Test
    fun screenCaptureWarningIsRedRiskEvent() {
        val warning = WarningFactory.screenCapture(1_700_000_000_000L, guardEnabled = false, count = 1)
        val result = evaluate(baseState(), listOf(warning))
        assertEquals(RiskLevel.EVENT, result.level)
        assertEquals(DetectionScope.EVENT, result.scope)
    }

    @Test
    fun hiddenWarningStillDrivesOverallStatus() {
        val warning = WarningFactory.screenCapture(1_700_000_000_000L, guardEnabled = true, count = 2)
        val result = evaluate(baseState(), listOf(warning), setOf(warning.key))
        assertEquals(RiskLevel.EVENT, result.level)
        assertTrue("暂时隐藏警告不代表风险解除", result.hiddenByUser)
    }

    @Test
    fun touchObscuredWarningOverridesNormalState() {
        val warning = WarningFactory.touchObscured(
            now = 1_700_000_000_000L,
            status = com.dsh.secmonitor.core.ObscurationStatus.FULLY_OBSCURED,
            flags = 1,
            blocked = true,
            blockedCount = 1
        )
        val result = evaluate(baseState(), listOf(warning))
        assertEquals(RiskLevel.HIGH, result.level)
        assertTrue(result.measure.contains("已被拦截"))
    }
}
