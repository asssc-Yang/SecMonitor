package com.dsh.secmonitor

import com.dsh.secmonitor.core.ClipboardClassifier
import com.dsh.secmonitor.core.DisplayShareClassifier
import com.dsh.secmonitor.core.EventCategory
import com.dsh.secmonitor.core.ImeClassifier
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.ScreenRecordingClassifier
import com.dsh.secmonitor.core.WarningFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 屏幕共享 / 输入法 / 剪切板判定的单元测试。
 *
 * 重点验证「不误报、不谎报」：
 * - 无法判断时必须返回灰色未知；
 * - 录制状态必须严格跟随系统回调值；
 * - 剪切板只根据元数据分级，且从不涉及内容。
 */
class PrivacyClassifierTest {

    // ---------------- 屏幕共享 ----------------

    @Test
    fun screenRecordingCallbackValuesAreStrict() {
        assertEquals(true, ScreenRecordingClassifier.isRecording(ScreenRecordingClassifier.STATE_VISIBLE))
        assertEquals(false, ScreenRecordingClassifier.isRecording(ScreenRecordingClassifier.STATE_NOT_VISIBLE))
        assertNull("无法识别的状态值必须按未知处理", ScreenRecordingClassifier.isRecording(7))
    }

    @Test
    fun systemRecordingReportIsRiskEvent() {
        val result = DisplayShareClassifier.assess(
            sdkInt = 35,
            displayCount = 1,
            extraDisplays = emptyList(),
            screenRecording = true,
            recordingApiAvailable = true
        )
        assertEquals(RiskLevel.EVENT, result.level)
        assertTrue(result.detail.contains("都可能被对方看到"))

        // 配套的警告文案必须说明系统不提供「是哪个应用在录制」
        val warning = WarningFactory.screenRecording(1L, started = true)
        assertEquals(RiskLevel.EVENT, warning.level)
        assertTrue(warning.reason.contains("不提供是哪个应用在录制"))
    }

    @Test
    fun extraDisplayIsNoticeNotRisk() {
        val result = DisplayShareClassifier.assess(
            sdkInt = 34,
            displayCount = 2,
            extraDisplays = listOf("额外显示 #1 VirtualDisplay"),
            screenRecording = null,
            recordingApiAvailable = false
        )
        assertEquals(RiskLevel.NOTICE, result.level)
        assertTrue("必须说明可能来自系统自带虚拟显示", result.detail.contains("系统自带"))
    }

    @Test
    fun noSignalOnOldPlatformStaysUnknownNotSafe() {
        val result = DisplayShareClassifier.assess(
            sdkInt = 30,
            displayCount = 1,
            extraDisplays = emptyList(),
            screenRecording = null,
            recordingApiAvailable = false
        )
        assertEquals(RiskLevel.UNKNOWN, result.level)
        assertTrue(result.detail.contains("不等于屏幕没有被共享"))
    }

    @Test
    fun clearStateOnlyWhenSystemActuallySaysSo() {
        val result = DisplayShareClassifier.assess(
            sdkInt = 35,
            displayCount = 1,
            extraDisplays = emptyList(),
            screenRecording = false,
            recordingApiAvailable = true
        )
        assertEquals(RiskLevel.NORMAL, result.level)
        assertTrue("即使正常也必须声明能力边界", result.detail.contains("不能证明"))
    }

    @Test
    fun registeredButNoCallbackYetIsUnknown() {
        val result = DisplayShareClassifier.assess(
            sdkInt = 35,
            displayCount = 1,
            extraDisplays = emptyList(),
            screenRecording = null,
            recordingApiAvailable = true
        )
        assertEquals(RiskLevel.UNKNOWN, result.level)
    }

    // ---------------- 输入法 ----------------

    @Test
    fun systemImeIsNormalButNotClaimedSafe() {
        val result = ImeClassifier.assess("com.android.inputmethod.latin", true, 2)
        assertEquals(RiskLevel.NORMAL, result.level)
        assertEquals(false, result.isThirdParty)
        assertTrue("不能因为来自系统就宣称安全", result.detail.contains("不代表该输入法一定安全"))
    }

    @Test
    fun thirdPartyImeIsNoticeAndExplainsLimits() {
        val result = ImeClassifier.assess("com.example.keyboard", false, 3)
        assertEquals(RiskLevel.NOTICE, result.level)
        assertEquals(true, result.isThirdParty)
        assertTrue(result.detail.contains("无法检测它是否记录"))
    }

    @Test
    fun unknownImeOriginStaysGrey() {
        val result = ImeClassifier.assess("com.example.keyboard", null, 1)
        assertEquals(RiskLevel.UNKNOWN, result.level)
        assertNull(result.isThirdParty)
    }

    @Test
    fun emptyImePackageStaysGrey() {
        val result = ImeClassifier.assess("", null, 0)
        assertEquals(RiskLevel.UNKNOWN, result.level)
    }

    // ---------------- 剪切板 ----------------

    @Test
    fun unreadableClipboardIsGreyNotSafeNotRisk() {
        val result = ClipboardClassifier.assess(
            mimeTypes = emptyList(),
            sensitive = false,
            fromSelf = false,
            descriptionReadable = false
        )
        assertEquals(RiskLevel.UNKNOWN, result.level)
        assertEquals(EventCategory.CLIPBOARD_UNREADABLE, result.category)
        assertTrue(result.detail.contains("既不代表安全"))
    }

    @Test
    fun sensitiveClipboardIsNotice() {
        val result = ClipboardClassifier.assess(
            mimeTypes = listOf("text/plain"),
            sensitive = true,
            fromSelf = false,
            descriptionReadable = true
        )
        assertEquals(RiskLevel.NOTICE, result.level)
        assertEquals(EventCategory.CLIPBOARD_SENSITIVE, result.category)
        assertTrue(result.detail.contains("从不读取内容"))
    }

    @Test
    fun selfWrittenClipboardIsNormal() {
        val result = ClipboardClassifier.assess(
            mimeTypes = listOf("text/plain"),
            sensitive = false,
            fromSelf = true,
            descriptionReadable = true
        )
        assertEquals(RiskLevel.NORMAL, result.level)
        assertEquals(EventCategory.CLIPBOARD_CHANGED, result.category)
    }

    @Test
    fun externalClipboardChangeIsNoticeWithoutAccusingAnyApp() {
        val result = ClipboardClassifier.assess(
            mimeTypes = listOf("text/plain"),
            sensitive = false,
            fromSelf = false,
            descriptionReadable = true
        )
        assertEquals(RiskLevel.NOTICE, result.level)
        assertTrue("不得指控具体应用", result.detail.contains("无法得知是哪个应用"))
        assertFalse(result.detail.contains("恶意"))
    }
}
