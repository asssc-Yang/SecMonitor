package com.dsh.secmonitor

import com.dsh.secmonitor.core.InputOrigin
import com.dsh.secmonitor.core.InputOriginClassifier
import com.dsh.secmonitor.core.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 「键入 / 粘贴」判定的单元测试。
 *
 * 重点：
 * - 粘贴必须优先于输入法通道（避免粘贴被误判成键入）；
 * - 无法判断时必须落到「来源未知」，绝不能猜成粘贴；
 * - 文案必须写明检测不到的部分（输入法自带剪贴板）。
 */
class InputOriginClassifierTest {

    private fun classify(
        previous: String,
        current: String,
        ime: Boolean = false,
        paste: Boolean = false,
        drag: Boolean = false,
        programmatic: Boolean = false
    ) = InputOriginClassifier.classify(previous, current, ime, paste, drag, programmatic)

    @Test
    fun imeChannelIsTyped() {
        assertEquals(InputOrigin.TYPED, classify("abc", "abcd", ime = true))
    }

    @Test
    fun pasteWinsOverImeChannel() {
        // 粘贴发生在输入法通道刚被标记的时间窗内时，必须仍然判定为粘贴
        assertEquals(InputOrigin.PASTED, classify("abc", "abcXYZ", ime = true, paste = true))
    }

    @Test
    fun clearWinsOverEverything() {
        assertEquals(InputOrigin.CLEARED, classify("abc", "", ime = true, paste = true))
    }

    @Test
    fun dragIsDetectedSeparately() {
        assertEquals(InputOrigin.DRAGGED, classify("abc", "abcD", drag = true))
    }

    @Test
    fun programmaticChangeIsNotTreatedAsPaste() {
        assertEquals(InputOrigin.PROGRAMMATIC, classify("abc", "abcd", programmatic = true))
    }

    @Test
    fun unknownSourceStaysUnknownNotPaste() {
        // 既不走输入法通道，也不是粘贴/拖拽（例如自动填充、无障碍服务写入）
        assertEquals(InputOrigin.UNKNOWN_SOURCE, classify("abc", "abcAutofill"))
    }

    @Test
    fun pasteAssessmentIsNoticeAndDisclosesLimits() {
        val result = InputOriginClassifier.assess(InputOrigin.PASTED, insertedLength = 12)
        assertEquals(RiskLevel.NOTICE, result.level)
        assertTrue("必须说明不读取剪贴板内容", result.detail.contains("不读取剪贴板内容"))
        assertTrue("必须说明输入法自带剪贴板检测不到", result.detail.contains("输入法自带剪贴板"))
        assertTrue("必须给出插入长度", result.detail.contains("12"))
    }

    @Test
    fun typedAssessmentDoesNotOverclaim() {
        val result = InputOriginClassifier.assess(InputOrigin.TYPED, insertedLength = 1)
        assertEquals(RiskLevel.NORMAL, result.level)
        assertTrue("不能宣称一定是人工敲键", result.detail.contains("无法把它与人工敲键区分开"))
    }

    @Test
    fun unknownAssessmentExplicitlyRefusesToCallItPaste() {
        val result = InputOriginClassifier.assess(InputOrigin.UNKNOWN_SOURCE, insertedLength = 5)
        assertEquals(RiskLevel.UNKNOWN, result.level)
        assertTrue(result.detail.contains("不会把它判定为粘贴"))
    }

    @Test
    fun emptyFieldIsUnknownNotSafe() {
        val result = InputOriginClassifier.assess(InputOrigin.NONE, insertedLength = 0)
        assertEquals(RiskLevel.UNKNOWN, result.level)
    }

    @Test
    fun clearedIsStatusNotRisk() {
        val result = InputOriginClassifier.assess(InputOrigin.CLEARED, insertedLength = 0)
        assertEquals(RiskLevel.STATUS, result.level)
    }

    @Test
    fun summaryListsAllFourCounters() {
        val text = InputOriginClassifier.summarize(3, 2, 1, 4)
        assertTrue(text.contains("键入 3"))
        assertTrue(text.contains("粘贴 2"))
        assertTrue(text.contains("拖拽 1"))
        assertTrue(text.contains("来源未知 4"))
    }
}
