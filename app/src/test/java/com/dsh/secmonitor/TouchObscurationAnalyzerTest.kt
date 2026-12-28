package com.dsh.secmonitor

import android.view.MotionEvent
import com.dsh.secmonitor.core.ObscurationStatus
import com.dsh.secmonitor.monitor.TouchObscurationAnalyzer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 触摸遮挡判定的纯逻辑测试（不依赖设备）。 */
class TouchObscurationAnalyzerTest {

    @Test
    fun flagConstantsMatchPlatformValues() {
        assertEquals(MotionEvent.FLAG_WINDOW_IS_OBSCURED, TouchObscurationAnalyzer.FLAG_WINDOW_IS_OBSCURED)
        assertEquals(
            MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED,
            TouchObscurationAnalyzer.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
        )
    }

    @Test
    fun cleanDownIsClear() {
        assertEquals(
            ObscurationStatus.CLEAR,
            TouchObscurationAnalyzer.classify(TouchObscurationAnalyzer.ACTION_DOWN_ID, 0x0, 34)
        )
    }

    @Test
    fun fullyObscuredFlagIsDetectedOnAllSupportedVersions() {
        for (sdk in intArrayOf(24, 28, 29, 31, 34)) {
            assertEquals(
                "API " + sdk,
                ObscurationStatus.FULLY_OBSCURED,
                TouchObscurationAnalyzer.classify(TouchObscurationAnalyzer.ACTION_DOWN_ID, 0x1, sdk)
            )
        }
    }

    @Test
    fun partialFlagRequiresApi29() {
        assertEquals(
            ObscurationStatus.PARTIALLY_OBSCURED,
            TouchObscurationAnalyzer.classify(TouchObscurationAnalyzer.ACTION_DOWN_ID, 0x2, 29)
        )
        assertEquals(
            "API 28 不提供部分遮挡标志",
            ObscurationStatus.CLEAR,
            TouchObscurationAnalyzer.classify(TouchObscurationAnalyzer.ACTION_DOWN_ID, 0x2, 28)
        )
    }

    @Test
    fun fullFlagWinsOverPartialFlag() {
        assertEquals(
            ObscurationStatus.FULLY_OBSCURED,
            TouchObscurationAnalyzer.classify(TouchObscurationAnalyzer.ACTION_DOWN_ID, 0x3, 34)
        )
    }

    @Test
    fun moveAndUpAreIgnoredToAvoidDuplicateRecords() {
        assertNull(TouchObscurationAnalyzer.classify(MotionEvent.ACTION_MOVE, 0x1, 34))
        assertNull(TouchObscurationAnalyzer.classify(MotionEvent.ACTION_UP, 0x1, 34))
    }

    @Test
    fun blockingPolicyDefaultsToFullOcclusionOnly() {
        assertTrue(
            TouchObscurationAnalyzer.shouldBlock(ObscurationStatus.FULLY_OBSCURED, true, false)
        )
        assertFalse(
            TouchObscurationAnalyzer.shouldBlock(ObscurationStatus.PARTIALLY_OBSCURED, true, false)
        )
        assertFalse(
            TouchObscurationAnalyzer.shouldBlock(ObscurationStatus.CLEAR, true, true)
        )
    }
}
