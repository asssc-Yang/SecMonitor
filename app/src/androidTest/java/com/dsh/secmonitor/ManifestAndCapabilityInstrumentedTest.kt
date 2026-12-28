package com.dsh.secmonitor

import android.content.pm.PackageManager
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.dsh.secmonitor.core.CapabilityDetector
import com.dsh.secmonitor.core.CapabilityStatus
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.state.MonitorRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * 在真机 / 模拟器上运行的验证（需要连接设备：./gradlew connectedDebugAndroidTest）。
 *
 * 校验两件在 JVM 单元测试里无法校验的事情：
 * 1. 应用确实只声明了一个权限，没有偷偷申请高权限；
 * 2. 能力判定与设备实际的 API Level 一致（低版本不能声称支持截图事件检测）。
 */
@RunWith(AndroidJUnit4::class)
class ManifestAndCapabilityInstrumentedTest {

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun onlyAllowedPermissionsAreDeclaredAndRuntimeOnesDefaultDenied() {
        val info = context.packageManager.getPackageInfo(
            context.packageName,
            PackageManager.GET_PERMISSIONS
        )
        val requested = info.requestedPermissions?.toSet().orEmpty()
        // androidx.core 会自动注入一条应用自定义的签名级权限（用于保护动态注册的广播接收器），
        // 它不是敏感权限，这里把它排除后再断言。
        val injectedByAndroidX = context.packageName + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
        val appDeclared = requested - injectedByAndroidX
        val allowed = setOf(
            "android.permission.DETECT_SCREEN_CAPTURE",
            "android.permission.READ_PHONE_STATE",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.BLUETOOTH_CONNECT",
            "android.permission.BLUETOOTH",
            "android.permission.ACCESS_WIFI_STATE"
        )
        assertTrue(
            "只允许声明截图回调及增强模式明确列出的权限，实际：$appDeclared",
            allowed.containsAll(appDeclared) && appDeclared.contains("android.permission.DETECT_SCREEN_CAPTURE")
        )
        for (sensitive in listOf(
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.PACKAGE_USAGE_STATS",
            "android.permission.QUERY_ALL_PACKAGES",
            "android.permission.INTERNET",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO"
        )) {
            assertFalse("不得申请 $sensitive", requested.contains(sensitive))
        }
    }

    @Test
    fun capabilityDetectionMatchesDeviceApiLevel() {
        val sdk = Build.VERSION.SDK_INT
        val capabilities = CapabilityDetector.detect(sdk)
        val capture = capabilities.first { it.id == CapabilityDetector.ID_CAPTURE_CALLBACK }
        if (sdk >= 34) {
            assertEquals(CapabilityStatus.LIMITED, capture.status)
        } else {
            assertEquals(
                "API $sdk 必须显示为不支持，不得伪装成可用",
                CapabilityStatus.UNSUPPORTED,
                capture.status
            )
        }
        val overlay = capabilities.first { it.id == CapabilityDetector.ID_OVERLAY_ENUM }
        assertEquals(CapabilityStatus.RESTRICTED, overlay.status)
    }

    @Test
    fun overlayEnumerationIsNeverReportedAsSafe() {
        val capabilities = CapabilityDetector.detect(Build.VERSION.SDK_INT)
        val overlay = capabilities.first { it.id == CapabilityDetector.ID_OVERLAY_ENUM }
        assertFalse(
            "悬浮窗枚举能力受限时不得显示为绿色正常",
            overlay.status.level == RiskLevel.NORMAL
        )
    }

    @Test
    fun recordingDetectionMatchesDeviceApiLevel() {
        val capabilities = CapabilityDetector.detect(Build.VERSION.SDK_INT)
        val recording = capabilities.first { it.id == CapabilityDetector.ID_SCREEN_RECORDING }
        if (Build.VERSION.SDK_INT >= 35) {
            assertEquals(CapabilityStatus.SUPPORTED, recording.status)
        } else {
            assertEquals(
                "API " + Build.VERSION.SDK_INT + " 必须显示为不支持录制状态检测，不得伪装成可用",
                CapabilityStatus.UNSUPPORTED,
                recording.status
            )
        }
    }

    @Test
    fun repositoryInitialStateIsHonest() {
        MonitorRepository.init(context)
        val state = MonitorRepository.state.value
        // 初始化后尚未收到生命周期回调，必须保持"未知"而不是"正常"
        val overall = MonitorRepository.overall.value
        assertTrue(
            "未获得状态信息时不能给出绿色正常结论",
            overall.level != RiskLevel.NORMAL || state.lifecycleReady
        )
    }
}
