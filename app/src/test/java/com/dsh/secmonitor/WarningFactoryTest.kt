package com.dsh.secmonitor

import com.dsh.secmonitor.core.DetectionScope
import com.dsh.secmonitor.core.ObscurationStatus
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.WarningFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** 文案规则测试：只有真的拦截了才允许出现"已拦截"，结论必须标明适用范围。 */
class WarningFactoryTest {

    @Test
    fun unblockedTouchWarningNeverClaimsBlocking() {
        val warning = WarningFactory.touchObscured(
            now = 1L,
            status = ObscurationStatus.FULLY_OBSCURED,
            flags = 1,
            blocked = false,
            blockedCount = 0
        )
        assertFalse(warning.blocked)
        assertFalse("未拦截时不能显示已拦截", warning.measure.contains("已被拦截"))
        assertTrue(warning.measure.contains("未拦截"))
    }

    @Test
    fun blockedTouchWarningReportsRealInterception() {
        val warning = WarningFactory.touchObscured(
            now = 1L,
            status = ObscurationStatus.FULLY_OBSCURED,
            flags = 1,
            blocked = true,
            blockedCount = 3
        )
        assertTrue(warning.blocked)
        assertTrue(warning.measure.contains("已被拦截"))
        assertTrue(warning.measure.contains("3"))
    }

    @Test
    fun touchWarningIsEventScopedAndLevelMatchesCategory() {
        val warning = WarningFactory.touchObscured(
            now = 1L,
            status = ObscurationStatus.PARTIALLY_OBSCURED,
            flags = 2,
            blocked = false,
            blockedCount = 0
        )
        assertEquals(DetectionScope.EVENT, warning.scope)
        assertEquals(RiskLevel.POTENTIAL, warning.level)
        assertTrue(warning.reason.contains("0x2"))
    }

    @Test
    fun focusWarningIsStateScopedNoticeWithoutOverlayClaim() {
        val warning = WarningFactory.focusLost(1L)
        assertEquals(RiskLevel.NOTICE, warning.level)
        assertEquals(DetectionScope.STATE, warning.scope)
        assertTrue(warning.reason.contains("不能据此确认存在悬浮窗"))
    }

    @Test
    fun screenCaptureWarningMentionsApiLimits() {
        val warning = WarningFactory.screenCapture(1L, guardEnabled = true, count = 1)
        assertEquals(RiskLevel.EVENT, warning.level)
        assertTrue(warning.reason.contains("不提供截图内容"))
        assertTrue(warning.measure.contains("不能仅凭回调推断"))
    }
}
