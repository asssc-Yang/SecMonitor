package com.dsh.secmonitor

import com.dsh.secmonitor.core.AccessibilitySnapshot
import com.dsh.secmonitor.core.DeviceBehaviorClassifier
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.SessionSwitchStats
import com.dsh.secmonitor.core.WindowMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 窗口 / 无障碍 / 离屏统计的判定测试。
 *
 * 关键立场：这些信号都只做**中性描述**，不下"是否违规"的结论。
 */
class DeviceBehaviorTest {

    // ---------- 无障碍 ----------

    @Test
    fun unreadableAccessibilityIsUnknown() {
        val result = DeviceBehaviorClassifier.assessAccessibility(AccessibilitySnapshot(readable = false))
        assertEquals(RiskLevel.UNKNOWN, result.level)
    }

    @Test
    fun noAccessibilityServiceIsNormal() {
        val result = DeviceBehaviorClassifier.assessAccessibility(
            AccessibilitySnapshot(enabledCount = 0, readable = true)
        )
        assertEquals(RiskLevel.NORMAL, result.level)
    }

    @Test
    fun enabledAccessibilityServiceIsNoticeAndListsThem() {
        val result = DeviceBehaviorClassifier.assessAccessibility(
            AccessibilitySnapshot(
                enabledCount = 1,
                serviceLabels = listOf("某某读屏（com.example.screenreader）"),
                readable = true
            )
        )
        assertEquals(RiskLevel.NOTICE, result.level)
        assertTrue(result.detail.contains("com.example.screenreader"))
        assertTrue("必须说明无障碍服务的能力边界", result.detail.contains("读取屏幕内容"))
    }

    // ---------- 窗口模式 ----------

    @Test
    fun windowModeLevels() {
        assertEquals(RiskLevel.UNKNOWN, DeviceBehaviorClassifier.assessWindow(WindowMode.UNKNOWN).level)
        assertEquals(RiskLevel.NORMAL, DeviceBehaviorClassifier.assessWindow(WindowMode.FULLSCREEN).level)
        assertEquals(RiskLevel.NOTICE, DeviceBehaviorClassifier.assessWindow(WindowMode.MULTI_WINDOW).level)
        assertEquals(RiskLevel.NOTICE, DeviceBehaviorClassifier.assessWindow(WindowMode.PICTURE_IN_PICTURE).level)
    }

    @Test
    fun multiWindowIsDescribedAsFactNotViolation() {
        val result = DeviceBehaviorClassifier.assessWindow(WindowMode.MULTI_WINDOW)
        assertTrue(result.detail.contains("不代表异常"))
    }

    // ---------- 离屏统计 ----------

    @Test
    fun freshSessionIsNormal() {
        val result = DeviceBehaviorClassifier.assessSession(SessionSwitchStats(), 1_000L)
        assertEquals(RiskLevel.NORMAL, result.level)
    }

    @Test
    fun awayAndBackAccumulatesDuration() {
        val stats = SessionSwitchStats()
            .markedAway(1_000L)
            .markedReturned(6_000L)
            .markedAway(10_000L)
        assertEquals(2, stats.leaveCount)
        assertEquals(5_000L, stats.totalAwayMs)
        assertTrue(stats.isAway)
        // 当前仍在离屏中：1..15 秒 → 累计 5s + 5s = 10s
        assertEquals(10_000L, stats.effectiveAwayMs(15_000L))
    }

    @Test
    fun sessionAssessmentIsNeutral() {
        val stats = SessionSwitchStats().markedAway(0L).markedReturned(3_000L)
        val result = DeviceBehaviorClassifier.assessSession(stats, 10_000L)
        assertEquals(RiskLevel.NOTICE, result.level)
        assertTrue("必须声明不做违规判断", result.detail.contains("不据此做任何违规判断"))
        assertFalse(result.detail.contains("作弊"))
    }
}
