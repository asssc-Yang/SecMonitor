package com.dsh.secmonitor

import com.dsh.secmonitor.core.EventCategory
import com.dsh.secmonitor.core.EventLogPolicy
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.SecurityEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** 事件去重与容量控制测试：保证不会因连续回调产生重复记录。 */
class EventLogPolicyTest {

    private fun event(
        id: Long,
        timestamp: Long,
        category: EventCategory = EventCategory.SCREEN_CAPTURE,
        level: RiskLevel = RiskLevel.EVENT,
        result: String = "系统截图检测回调已触发"
    ) = SecurityEvent(
        id = id,
        timestamp = timestamp,
        category = category,
        level = level,
        result = result,
        blocked = false,
        description = "测试",
        source = "Test"
    )

    @Test
    fun identicalEventInsideWindowIsDropped() {
        val existing = listOf(event(1, 1_000L))
        val candidate = event(2, 1_000L + EventLogPolicy.DEDUPE_WINDOW_MS)
        assertTrue(EventLogPolicy.isDuplicate(existing, candidate))
        assertSame(existing, EventLogPolicy.apply(existing, candidate))
    }

    @Test
    fun identicalEventOutsideWindowIsKept() {
        val existing = listOf(event(1, 1_000L))
        val candidate = event(2, 1_000L + EventLogPolicy.DEDUPE_WINDOW_MS + 1)
        val result = EventLogPolicy.apply(existing, candidate)
        assertEquals(2, result.size)
    }

    @Test
    fun differentCategoryIsAlwaysKept() {
        val existing = listOf(event(1, 1_000L))
        val candidate = event(2, 1_000L, category = EventCategory.TOUCH_BLOCKED)
        assertEquals(2, EventLogPolicy.apply(existing, candidate).size)
    }

    @Test
    fun listIsTrimmedToMaximumSize() {
        var list = emptyList<SecurityEvent>()
        var time = 1_000L
        repeat(EventLogPolicy.MAX_EVENTS + 20) { index ->
            time += EventLogPolicy.DEDUPE_WINDOW_MS + 1
            list = EventLogPolicy.apply(list, event(index.toLong(), time, result = "记录 " + index))
        }
        assertEquals(EventLogPolicy.MAX_EVENTS, list.size)
        assertEquals("记录 20", list.first().result)
    }
}
