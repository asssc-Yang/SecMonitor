package com.dsh.secmonitor.ui

import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import android.view.View
import androidx.activity.ComponentActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.dsh.secmonitor.core.WindowMode
import com.dsh.secmonitor.monitor.ScreenCaptureMonitor
import com.dsh.secmonitor.monitor.ScreenshotGuard
import com.dsh.secmonitor.monitor.TouchObscurationAnalyzer
import com.dsh.secmonitor.state.MonitorRepository
import kotlinx.coroutines.launch

/**
 * 所有被监测页面的基类。
 *
 * 负责四件事（全部使用公开 API，不需要任何特殊权限）：
 * 1. 窗口焦点上报：onWindowFocusChanged -> MonitorRepository；
 * 2. 触摸遮挡检测与拦截：dispatchTouchEvent 读取 MotionEvent 遮挡标志；
 * 3. 截图防护：根据全局开关为当前窗口设置/清除 FLAG_SECURE；
 * 4. 截图事件检测：onStart 注册 / onStop 注销 ScreenCaptureCallback（API 34+）。
 *
 * 注意：Activity 重建（屏幕旋转、深色模式切换）时 onCreate/onResume 会重新执行，
 * 因此 FLAG_SECURE 与检测回调都会按当前状态重新应用，开关状态不会丢失。
 */
abstract class BaseMonitoredActivity : ComponentActivity() {

    /** 本页面是否注册系统截图事件检测回调。 */
    protected open val enableScreenCaptureDetection: Boolean = true

    /** 本页面是否强制开启截图防护（用于演示"指定 Activity 启用防护"）。 */
    protected open val forceSecureWindow: Boolean = false

    /** 拦截被判定为完全遮挡的触摸事件。 */
    protected open var blockFullyObscuredTouches: Boolean = true

    /** 拦截被判定为部分遮挡的触摸事件（默认关闭：只警告不拦截）。 */
    protected open var blockPartiallyObscuredTouches: Boolean = false

    private var captureMonitor: ScreenCaptureMonitor? = null
    private var imeInsetsAttached = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        MonitorRepository.onActivityCreated(this)
        applySecureFlag()
        observeGuardSetting()
    }

    override fun onResume() {
        super.onResume()
        // 从其他页面返回或 Activity 重建后重新应用，保证开关状态始终一致
        applySecureFlag()
        MonitorRepository.tick()
        attachImeInsetsListener()
        // 窗口模式（多窗口 / 画中画）读数，无需权限
        MonitorRepository.onWindowModeChanged(currentWindowMode())
    }

    /**
     * 监听输入法面板的显示与隐藏。
     *
     * 使用 WindowInsetsCompat（androidx 兼容层）判断 IME 是否可见，
     * 这是 Android 上判断「软键盘是否正在显示」最可靠且无需权限的公开方式。
     */
    private fun attachImeInsetsListener() {
        if (imeInsetsAttached) return
        val content = window.decorView.findViewById<View>(android.R.id.content) ?: return
        ViewCompat.setOnApplyWindowInsetsListener(content) { view, insets ->
            MonitorRepository.onImeVisibility(insets.isVisible(WindowInsetsCompat.Type.ime()))
            ViewCompat.onApplyWindowInsets(view, insets)
        }
        imeInsetsAttached = true
    }

    override fun onStart() {
        super.onStart()
        // Android 15（API 35）及以上：注册系统录制 / 共享状态回调。
        // 低版本不支持时不会注册任何回调，界面显示灰色「不支持」，不会伪造结果。
        MonitorRepository.attachScreenRecordingMonitor(this)
        if (!enableScreenCaptureDetection) return
        val monitor = captureMonitor ?: ScreenCaptureMonitor(this) {
            // 只有系统真实回调才会执行到这里（低版本设备不会产生回调）
            MonitorRepository.onScreenCaptured(this)
        }.also { captureMonitor = it }
        val registered = monitor.register()
        MonitorRepository.setCaptureDetectorStatus(monitor.isSupported, registered, monitor.statusNote)
    }

    override fun onStop() {
        MonitorRepository.detachScreenRecordingMonitor()
        captureMonitor?.let { monitor ->
            monitor.unregister()
            MonitorRepository.setCaptureDetectorStatus(monitor.isSupported, false, monitor.statusNote)
        }
        super.onStop()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        MonitorRepository.onWindowFocusChanged(this, hasFocus)
    }

    // 带 Configuration 的重载是 API 26+；低版本框架不会调用它，因此 super 调用按版本守卫。
    override fun onMultiWindowModeChanged(isInMultiWindowMode: Boolean, newConfig: android.content.res.Configuration) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            super.onMultiWindowModeChanged(isInMultiWindowMode, newConfig)
        }
        MonitorRepository.onWindowModeChanged(currentWindowMode())
    }

    override fun onPictureInPictureModeChanged(isInPictureInPictureMode: Boolean, newConfig: android.content.res.Configuration) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            super.onPictureInPictureModeChanged(isInPictureInPictureMode, newConfig)
        }
        MonitorRepository.onWindowModeChanged(currentWindowMode())
    }

    /** 读取当前真实的窗口模式（公开 API，无需权限）。 */
    private fun currentWindowMode(): WindowMode = when {
        isInPictureInPictureMode -> WindowMode.PICTURE_IN_PICTURE
        isInMultiWindowMode -> WindowMode.MULTI_WINDOW
        else -> WindowMode.FULLSCREEN
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        val finding = TouchObscurationAnalyzer.inspect(
            event = ev,
            activityName = javaClass.simpleName,
            now = System.currentTimeMillis(),
            sdkInt = Build.VERSION.SDK_INT
        )
        if (finding != null) {
            val blocking = TouchObscurationAnalyzer.shouldBlock(
                status = finding.status,
                blockFullyObscured = blockFullyObscuredTouches,
                blockPartiallyObscured = blockPartiallyObscuredTouches
            )
            MonitorRepository.onTouchInspected(this, finding, blocking)
            if (blocking) {
                // 真正拦截：本次触摸不再下发给任何子 View，敏感操作不会被执行
                return true
            }
        }
        return super.dispatchTouchEvent(ev)
    }

    /** 应用/清除 FLAG_SECURE，并上报当前窗口真实的安全标志状态。 */
    protected fun applySecureFlag() {
        val enabled = forceSecureWindow || MonitorRepository.state.value.guardEnabled
        ScreenshotGuard.apply(window, enabled)
        MonitorRepository.onWindowSecureApplied(this, ScreenshotGuard.isSecure(window))
    }

    /** 监听全局截图防护开关变化，立即应用到当前窗口（无需重建 Activity）。 */
    private fun observeGuardSetting() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                MonitorRepository.state.collect { state ->
                    if (!forceSecureWindow) {
                        val secure = ScreenshotGuard.isSecure(window)
                        if (secure != state.guardEnabled) {
                            ScreenshotGuard.apply(window, state.guardEnabled)
                            MonitorRepository.onWindowSecureApplied(this@BaseMonitoredActivity, state.guardEnabled)
                        }
                    }
                }
            }
        }
    }
}
