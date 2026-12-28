package com.dsh.secmonitor

import com.dsh.secmonitor.core.CapabilityDetector
import com.dsh.secmonitor.core.CapabilityStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** 能力判定随系统版本变化的测试：低版本必须显示"不支持"，不得伪装成可用。 */
class CapabilityDetectorTest {

    private fun statusOf(sdk: Int, id: String): CapabilityStatus =
        CapabilityDetector.detect(sdk).first { it.id == id }.status

    @Test
    fun screenCaptureCallbackOnlyOnApi34AndAbove() {
        assertEquals(CapabilityStatus.UNSUPPORTED, statusOf(33, CapabilityDetector.ID_CAPTURE_CALLBACK))
        assertEquals(CapabilityStatus.UNSUPPORTED, statusOf(24, CapabilityDetector.ID_CAPTURE_CALLBACK))
        assertEquals(CapabilityStatus.LIMITED, statusOf(34, CapabilityDetector.ID_CAPTURE_CALLBACK))
        assertEquals(CapabilityStatus.LIMITED, statusOf(37, CapabilityDetector.ID_CAPTURE_CALLBACK))
    }

    @Test
    fun partialObscurationFlagRequiresApi29() {
        assertEquals(CapabilityStatus.UNSUPPORTED, statusOf(28, CapabilityDetector.ID_TOUCH_PARTIAL))
        assertEquals(CapabilityStatus.LIMITED, statusOf(29, CapabilityDetector.ID_TOUCH_PARTIAL))
    }

    @Test
    fun overlayEnumerationIsAlwaysRestricted() {
        for (sdk in intArrayOf(24, 29, 31, 34, 37)) {
            assertEquals(CapabilityStatus.RESTRICTED, statusOf(sdk, CapabilityDetector.ID_OVERLAY_ENUM))
        }
    }

    @Test
    fun recordingDetectionFollowsPlatformSupport() {
        // Android 15（API 35）起才有公开的录制状态回调，之前必须显示为「不支持」
        assertEquals(CapabilityStatus.UNSUPPORTED, statusOf(24, CapabilityDetector.ID_SCREEN_RECORDING))
        assertEquals(CapabilityStatus.UNSUPPORTED, statusOf(34, CapabilityDetector.ID_SCREEN_RECORDING))
        assertEquals(CapabilityStatus.SUPPORTED, statusOf(35, CapabilityDetector.ID_SCREEN_RECORDING))
        assertEquals(CapabilityStatus.SUPPORTED, statusOf(37, CapabilityDetector.ID_SCREEN_RECORDING))
    }

    @Test
    fun newPrivacyCapabilitiesAreHonestAboutLimits() {
        for (sdk in intArrayOf(24, 34, 35, 37)) {
            assertEquals(CapabilityStatus.LIMITED, statusOf(sdk, CapabilityDetector.ID_SCREEN_MIRROR))
            assertEquals(CapabilityStatus.LIMITED, statusOf(sdk, CapabilityDetector.ID_IME_IDENTITY))
            assertEquals(CapabilityStatus.LIMITED, statusOf(sdk, CapabilityDetector.ID_CLIPBOARD))
        }
    }

    @Test
    fun capabilityIdsAreUnique() {
        val ids = CapabilityDetector.detect(34).map { it.id }
        assertEquals(ids.size, ids.toSet().size)
    }

    @Test
    fun everyCapabilityHasNonEmptyDescription() {
        CapabilityDetector.detect(34).forEach {
            assertTrue(it.title.isNotEmpty())
            assertTrue(it.description.isNotEmpty())
            assertTrue(it.apiNote.isNotEmpty())
        }
    }
}
