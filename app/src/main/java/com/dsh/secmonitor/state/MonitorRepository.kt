package com.dsh.secmonitor.state

import android.app.Activity
import android.content.Context
import android.os.Handler
import android.os.Looper
import com.dsh.secmonitor.core.AccessibilitySnapshot
import com.dsh.secmonitor.core.ActiveWarning
import com.dsh.secmonitor.core.ClipboardClassifier
import com.dsh.secmonitor.core.ClipboardSnapshot
import com.dsh.secmonitor.core.DetectionScope
import com.dsh.secmonitor.core.DeviceBehaviorSnapshot
import com.dsh.secmonitor.core.DisplayShareClassifier
import com.dsh.secmonitor.core.EnhancedDetectionConfig
import com.dsh.secmonitor.core.EnvCheckResult
import com.dsh.secmonitor.core.EnvironmentAssessmentEvaluator
import com.dsh.secmonitor.core.EnvironmentSnapshot
import com.dsh.secmonitor.core.DisplayShareSnapshot
import com.dsh.secmonitor.core.EventCategory
import com.dsh.secmonitor.core.EventLogPolicy
import com.dsh.secmonitor.core.FocusState
import com.dsh.secmonitor.core.ImeClassifier
import com.dsh.secmonitor.core.ImeSnapshot
import com.dsh.secmonitor.core.ImeVisibility
import com.dsh.secmonitor.core.InputObservation
import com.dsh.secmonitor.core.InputOrigin
import com.dsh.secmonitor.core.MonitorState
import com.dsh.secmonitor.core.ObscurationStatus
import com.dsh.secmonitor.core.OverallStatus
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.RootAssessmentEvaluator
import com.dsh.secmonitor.core.RootCheckIds
import com.dsh.secmonitor.core.RootCheckResult
import com.dsh.secmonitor.core.RootCheckStatus
import com.dsh.secmonitor.core.RootSnapshot
import com.dsh.secmonitor.core.ScreenRecordingClassifier
import com.dsh.secmonitor.core.SecurityEvent
import com.dsh.secmonitor.core.SessionSwitchStats
import com.dsh.secmonitor.core.WindowMode
import com.dsh.secmonitor.core.StatusEvaluator
import com.dsh.secmonitor.core.TouchSnapshot
import com.dsh.secmonitor.core.WarningFactory
import com.dsh.secmonitor.monitor.ClipboardChange
import com.dsh.secmonitor.monitor.ClipboardMonitor
import com.dsh.secmonitor.monitor.DeviceBehaviorMonitor
import com.dsh.secmonitor.monitor.DisplayShareInfo
import com.dsh.secmonitor.monitor.EnvironmentDetector
import com.dsh.secmonitor.monitor.InputMethodMonitor
import com.dsh.secmonitor.monitor.RootDetector
import com.dsh.secmonitor.monitor.ScreenRecordingMonitor
import com.dsh.secmonitor.monitor.ScreenShareMonitor
import com.dsh.secmonitor.monitor.SystemPropReader
import com.dsh.secmonitor.monitor.TouchFinding
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.Executors

/**
 * 全局监测状态仓库（单例）。
 *
 * 设计约定：
 * - 所有方法都在主线程被调用（生命周期回调、触摸回调、点击事件）；
 * - 没有观测到的状态一律保持"未知"，绝不用推测值填充；
 * - 每次状态变化后重新计算全局安全状态（[StatusEvaluator]），界面通过 StateFlow 立即刷新。
 */
object MonitorRepository {

    /** "暂时隐藏"警告的时长：隐藏不等于风险解除。 */
    const val HIDE_WARNING_DURATION_MS = 10 * 60 * 1000L

    /** 输入法 / 显示设备等低频检测项的刷新间隔。 */
    private const val PRIVACY_REFRESH_INTERVAL_MS = 10000L

    /** 焦点丢失后延迟确认时长，避免"切换应用"造成的瞬时焦点变化产生误报。 */
    private const val FOCUS_CONFIRM_DELAY_MS = 800L

    private val mainHandler = Handler(Looper.getMainLooper())

    private var eventStore: EventStore? = null
    private var settings: SettingsStore? = null
    private var initialized = false
    private var nextEventId = 1L

    /** 已 start 的 Activity 数量，> 0 视为应用处于前台。 */
    private var startedActivityCount = 0

    /** 是否曾经离开过前台（用于避免首次启动就记录"回到前台"）。 */
    private var everWentBackground = false

    private val _state = MutableStateFlow(MonitorState())
    val state: StateFlow<MonitorState> = _state.asStateFlow()

    private val _events = MutableStateFlow<List<SecurityEvent>>(emptyList())
    val events: StateFlow<List<SecurityEvent>> = _events.asStateFlow()

    private val _warnings = MutableStateFlow<List<ActiveWarning>>(emptyList())
    val warnings: StateFlow<List<ActiveWarning>> = _warnings.asStateFlow()

    private val _hiddenWarnings = MutableStateFlow<Map<String, Long>>(emptyMap())

    /** key -> 隐藏到期时间戳。界面据此判断横幅是否隐藏，但风险状态本身不受影响。 */
    val hiddenWarnings: StateFlow<Map<String, Long>> = _hiddenWarnings.asStateFlow()

    private val _overall = MutableStateFlow(
        StatusEvaluator.evaluate(MonitorState(), emptyList(), emptySet(), 0L)
    )
    val overall: StateFlow<OverallStatus> = _overall.asStateFlow()

    private var pendingFocusLost: Runnable? = null

    // ---- 屏幕共享 / 输入法 / 剪切板（本次新增）----
    private var appContext: Context? = null
    private var imeMonitor: InputMethodMonitor? = null
    private var clipboardMonitor: ClipboardMonitor? = null
    private var displayMonitor: ScreenShareMonitor? = null
    private var recordingMonitor: ScreenRecordingMonitor? = null
    private var lastPrivacyRefreshAt = 0L

    /** 已经记录过「第三方输入法」事件的输入法包名，避免重复刷记录。 */
    private var thirdPartyImeLogged: String? = null

    // ---- Root 检测（本次新增）----
    /** root 检查包含文件扫描与 RootBeer 的 shell 调用，放到单线程后台执行。 */
    private val rootExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "secmonitor-root-check")
    }
    private var rootCheckInFlight = false
    private var rootRefreshPending = false
    private var lastDebuggerConnected: Boolean? = null

    // ---------------------------------------------------------------------
    // 初始化
    // ---------------------------------------------------------------------

    fun init(context: Context) {
        if (initialized) return
        val store = EventStore(context)
        val prefs = SettingsStore(context)
        eventStore = store
        settings = prefs

        val loaded = store.load()
        _events.value = loaded
        nextEventId = store.nextId(loaded)
        startedActivityCount = 0
        everWentBackground = false

        _state.value = MonitorState(
            guardEnabled = prefs.screenshotGuardEnabled,
            enhancedMode = prefs.enhancedDetectionEnabled,
            allowActiveSuProbe = prefs.allowActiveSuProbe
        )
        recompute(System.currentTimeMillis())
        initialized = true

        // 输入法 / 显示设备：应用级监听（开销小，且不做任何跨应用数据采集）
        val app = context.applicationContext
        appContext = app
        imeMonitor = InputMethodMonitor(app).also { monitor ->
            monitor.register { snapshot -> onImeSnapshot(snapshot) }
        }
        displayMonitor = ScreenShareMonitor(app).also { monitor ->
            monitor.register { info -> onDisplayShareChanged(info) }
        }
        // 剪切板：只在应用界面处于前台期间监听（见 startClipboardObservation）
        clipboardMonitor = ClipboardMonitor(app)

        lastPrivacyRefreshAt = System.currentTimeMillis()
        refreshPrivacyState()
        refreshRootState()
        refreshDeviceBehavior()
    }

    private fun ensureInitialized(context: Context) {
        if (!initialized) init(context)
    }

    // ---------------------------------------------------------------------
    // Activity 生命周期
    // ---------------------------------------------------------------------

    fun onActivityCreated(activity: Activity) {
        ensureInitialized(activity)
        _state.value = _state.value.copy(
            lifecycleReady = true,
            lastUpdated = System.currentTimeMillis()
        )
    }

    fun onActivityStarted(activity: Activity) {
        ensureInitialized(activity)
        startedActivityCount += 1
        val wasForeground = _state.value.isInForeground
        _state.value = _state.value.copy(
            lifecycleReady = true,
            isInForeground = true,
            startedActivityCount = startedActivityCount,
            visibleActivity = simpleName(activity),
            lastUpdated = System.currentTimeMillis()
        )
        if (!wasForeground) {
            startClipboardObservation()
            // 会话离屏统计：回到前台时结算上一次离屏时长
            val behavior = _state.value.deviceBehavior
            if (behavior.session.isAway) {
                val now = System.currentTimeMillis()
                _state.value = _state.value.copy(
                    deviceBehavior = behavior.copy(session = behavior.session.markedReturned(now), lastUpdatedAt = now)
                )
            }
        }
        if (!wasForeground && everWentBackground) {
            recordEvent(
                category = EventCategory.APP_FOREGROUND,
                level = EventCategory.APP_FOREGROUND.defaultLevel,
                result = "应用重新回到前台可见状态。",
                blocked = false,
                description = "检测已恢复，焦点与触摸状态会重新采集；后台期间不采集触摸事件，也不会弹出任何通知打扰其他应用。",
                source = simpleName(activity)
            )
        }
        recompute(System.currentTimeMillis())
    }

    fun onActivityResumed(activity: Activity) {
        ensureInitialized(activity)
        _state.value = _state.value.copy(
            activityResumed = true,
            resumedActivity = simpleName(activity),
            isInForeground = startedActivityCount > 0,
            // 焦点需要等待 onWindowFocusChanged 确认，此处先回到"未知"，避免沿用旧结论
            focusState = FocusState.UNKNOWN,
            lastUpdated = System.currentTimeMillis()
        )
        recompute(System.currentTimeMillis())
    }

    fun onActivityPaused(activity: Activity) {
        cancelPendingFocusLost()
        _state.value = _state.value.copy(
            activityResumed = false,
            focusState = FocusState.UNKNOWN,
            lastUpdated = System.currentTimeMillis()
        )
        recompute(System.currentTimeMillis())
    }

    fun onActivityStopped(activity: Activity) {
        startedActivityCount = (startedActivityCount - 1).coerceAtLeast(0)
        val snapshot = _state.value
        val leavingForeground = snapshot.isInForeground && startedActivityCount == 0
        cancelPendingFocusLost()
        _state.value = snapshot.copy(
            isInForeground = startedActivityCount > 0,
            startedActivityCount = startedActivityCount,
            activityResumed = if (startedActivityCount > 0) snapshot.activityResumed else false,
            focusState = FocusState.UNKNOWN,
            visibleActivity = if (startedActivityCount > 0) snapshot.visibleActivity else null,
            currentWindowSecure = if (startedActivityCount > 0) snapshot.currentWindowSecure else false,
            lastUpdated = System.currentTimeMillis()
        )
        if (leavingForeground) {
            everWentBackground = true
            stopClipboardObservation()
            // 会话离屏统计：记一次离屏并开始计时
            run {
                val now = System.currentTimeMillis()
                val behavior = _state.value.deviceBehavior
                _state.value = _state.value.copy(
                    deviceBehavior = behavior.copy(session = behavior.session.markedAway(now), lastUpdatedAt = now)
                )
                recordEvent(
                    category = EventCategory.SESSION_LEFT_APP,
                    level = EventCategory.SESSION_LEFT_APP.defaultLevel,
                    result = "应用离开前台（本次会话第 " + _state.value.deviceBehavior.session.leaveCount + " 次）。",
                    blocked = false,
                    description = "这是会话内的中性统计，只保存在本机；离屏本身不代表任何异常。",
                    source = SOURCE_DEVICE_BEHAVIOR,
                    timestamp = now
                )
            }
            // 进入后台后"当前窗口"已不存在，焦点警告自动归档为历史记录（不是被掩盖）
            resolveWarning(WarningFactory.KEY_FOCUS_LOST)
            recordEvent(
                category = EventCategory.APP_BACKGROUND,
                level = EventCategory.APP_BACKGROUND.defaultLevel,
                result = "应用进入后台（所有 Activity 已停止）。",
                blocked = false,
                description = "这是状态变化，不是悬浮窗风险。检测在后台暂停，也不会有任何弹窗或通知干扰其他应用。",
                source = simpleName(activity)
            )
        }
        recompute(System.currentTimeMillis())
    }

    // ---------------------------------------------------------------------
    // 窗口焦点
    // ---------------------------------------------------------------------

    fun onWindowFocusChanged(activity: Activity, hasFocus: Boolean) {
        ensureInitialized(activity)
        val current = _state.value
        if (hasFocus) {
            cancelPendingFocusLost()
            val hadFocusWarning = _warnings.value.any { it.key == WarningFactory.KEY_FOCUS_LOST }
            if (current.focusState != FocusState.FOCUSED) {
                _state.value = current.copy(
                    focusState = FocusState.FOCUSED,
                    lastUpdated = System.currentTimeMillis()
                )
            }
            if (hadFocusWarning) {
                resolveWarning(WarningFactory.KEY_FOCUS_LOST)
                recordEvent(
                    category = EventCategory.WINDOW_FOCUS_GAINED,
                    level = EventCategory.WINDOW_FOCUS_GAINED.defaultLevel,
                    result = "窗口重新获得焦点，之前的焦点提示已解除。",
                    blocked = false,
                    description = "焦点状态已重新验证为拥有焦点，对应的黄色提示按规则转为历史记录。",
                    source = simpleName(activity)
                )
            }
        } else {
            if (current.focusState != FocusState.UNFOCUSED) {
                _state.value = current.copy(
                    focusState = FocusState.UNFOCUSED,
                    lastUpdated = System.currentTimeMillis()
                )
            }
            scheduleFocusLostConfirmation(activity)
        }
        recompute(System.currentTimeMillis())
    }

    private fun scheduleFocusLostConfirmation(activity: Activity) {
        cancelPendingFocusLost()
        val runnable = Runnable {
            pendingFocusLost = null
            val snapshot = _state.value
            // 只有"仍然在前台但没有焦点"才记录：切换应用导致的焦点变化会随后进入后台，不会产生误报
            if (snapshot.isInForeground && snapshot.focusState == FocusState.UNFOCUSED) {
                val now = System.currentTimeMillis()
                raiseWarning(WarningFactory.focusLost(now))
                recordEvent(
                    category = EventCategory.WINDOW_FOCUS_LOST,
                    level = EventCategory.WINDOW_FOCUS_LOST.defaultLevel,
                    result = "窗口失去焦点：应用仍在前台，但当前窗口不再拥有焦点。",
                    blocked = false,
                    description = "焦点变化不能作为存在悬浮窗的证据。系统弹窗、输入法、多窗口/分屏模式、应用内对话框都会导致焦点变化。",
                    source = simpleName(activity),
                    timestamp = now
                )
            }
        }
        pendingFocusLost = runnable
        mainHandler.postDelayed(runnable, FOCUS_CONFIRM_DELAY_MS)
    }

    private fun cancelPendingFocusLost() {
        pendingFocusLost?.let { mainHandler.removeCallbacks(it) }
        pendingFocusLost = null
    }

    // ---------------------------------------------------------------------
    // 触摸遮挡
    // ---------------------------------------------------------------------

    /**
     * 记录一次触摸事件的遮挡判定结果。
     *
     * @param blocking 是否真的拦截了这次触摸（只有真的拦截才会显示"已拦截"）。
     */
    fun onTouchInspected(activity: Activity, finding: TouchFinding, blocking: Boolean) {
        ensureInitialized(activity)
        val now = finding.timestamp
        val snapshot = _state.value
        val blockedCount = snapshot.blockedTouchCount + if (blocking) 1 else 0
        _state.value = snapshot.copy(
            touch = TouchSnapshot(
                status = finding.status,
                timestamp = now,
                actionLabel = finding.actionLabel,
                flags = finding.flags,
                activity = simpleName(activity),
                blockedCount = blockedCount
            ),
            blockedTouchCount = blockedCount,
            lastUpdated = now
        )

        when (finding.status) {
            ObscurationStatus.FULLY_OBSCURED, ObscurationStatus.PARTIALLY_OBSCURED -> {
                val warning = WarningFactory.touchObscured(
                    now = now,
                    status = finding.status,
                    flags = finding.flags,
                    blocked = blocking,
                    blockedCount = blockedCount
                )
                raiseWarning(warning)
                recordEvent(
                    category = if (blocking) EventCategory.TOUCH_BLOCKED else warning.category,
                    level = warning.level,
                    result = finding.describe(),
                    blocked = blocking,
                    description = warning.reason + " " + warning.measure,
                    source = simpleName(activity),
                    timestamp = now
                )
            }
            // 未报告遮挡 / 暂无可判断事件：只更新状态，不写事件记录，避免刷屏
            ObscurationStatus.CLEAR, ObscurationStatus.NO_EVENT, ObscurationStatus.UNSUPPORTED -> Unit
        }
        recompute(now)
    }

    /** 用户主动记录一次"正常触摸基线"，用于确认遮挡检测链路是通的。 */
    fun recordTouchBaseline(activity: Activity) {
        ensureInitialized(activity)
        val finding = _state.value.touch
        val now = System.currentTimeMillis()
        recordEvent(
            category = EventCategory.TOUCH_CLEAN,
            level = EventCategory.TOUCH_CLEAN.defaultLevel,
            result = "记录一次触摸基线：最近一次触摸事件未报告遮挡标志（flags = 0x" +
                Integer.toHexString(finding.flags) + "）。",
            blocked = false,
            description = "该记录用于验证触摸事件能够被正常采集。它只说明这一次触摸没有被系统标记为遮挡，不能证明当前不存在任何悬浮窗。",
            source = simpleName(activity),
            timestamp = now
        )
        recompute(now)
    }

    /**
     * 敏感操作执行结果（用于验证"遮挡触摸是否真的被拦住"）。
     *
     * @param executed true = 操作真的执行了；false = 操作被程序拒绝（必须真的没有执行才允许传 false）。
     */
    fun recordSensitiveActionResult(activity: Activity, executed: Boolean, detail: String) {
        ensureInitialized(activity)
        val now = System.currentTimeMillis()
        recordEvent(
            category = if (executed) EventCategory.TOUCH_CLEAN else EventCategory.TOUCH_BLOCKED,
            level = if (executed) RiskLevel.NORMAL else RiskLevel.HIGH,
            result = if (executed) {
                "敏感操作已执行：本次触摸未被系统标记为遮挡。"
            } else {
                "敏感操作已被拒绝，操作未执行：" + detail
            },
            blocked = !executed,
            description = "该记录来自触摸遮挡检测演示页。只有程序确实拦截了操作时，界面与记录才会显示「已拦截」。",
            source = simpleName(activity),
            timestamp = now
        )
        recompute(now)
    }

    // ---------------------------------------------------------------------
    // 截图事件与截图防护
    // ---------------------------------------------------------------------

    fun setCaptureDetectorStatus(supported: Boolean, registered: Boolean, note: String) {
        _state.value = _state.value.copy(
            captureDetectorSupported = supported,
            captureDetectorRegistered = registered,
            captureDetectorNote = note,
            lastUpdated = System.currentTimeMillis()
        )
        recompute(System.currentTimeMillis())
    }

    /** 系统截图检测回调触发。 */
    fun onScreenCaptured(activity: Activity) {
        ensureInitialized(activity)
        val now = System.currentTimeMillis()
        val snapshot = _state.value
        val count = snapshot.captureCount + 1
        _state.value = snapshot.copy(
            captureCount = count,
            lastCaptureAt = now,
            lastUpdated = now
        )
        raiseWarning(WarningFactory.screenCapture(now, snapshot.guardEnabled, count))
        recordEvent(
            category = EventCategory.SCREEN_CAPTURE,
            level = EventCategory.SCREEN_CAPTURE.defaultLevel,
            result = "系统截图检测回调已触发（第 " + count + " 次，activity=" + simpleName(activity) + "）。",
            blocked = false,
            description = "截图事件不必然代表恶意行为，红色表示需要关注的风险事件。回调不提供截图内容，也不能说明使用的是哪一种截图途径；截图是否被阻止需要根据实际测试确认。",
            source = simpleName(activity),
            timestamp = now
        )
        recompute(now)
    }

    /** 当前页面实际生效的 FLAG_SECURE 状态。 */
    fun onWindowSecureApplied(activity: Activity, secure: Boolean) {
        _state.value = _state.value.copy(
            currentWindowSecure = secure,
            currentWindowSecureActivity = if (secure) simpleName(activity) else null,
            lastUpdated = System.currentTimeMillis()
        )
        recompute(System.currentTimeMillis())
    }

    fun setGuardEnabled(enabled: Boolean) {
        val snapshot = _state.value
        if (snapshot.guardEnabled == enabled) return
        settings?.screenshotGuardEnabled = enabled
        _state.value = snapshot.copy(
            guardEnabled = enabled,
            lastUpdated = System.currentTimeMillis()
        )
        recordEvent(
            category = if (enabled) EventCategory.SCREENSHOT_GUARD_ON else EventCategory.SCREENSHOT_GUARD_OFF,
            level = RiskLevel.GUARDED,
            result = if (enabled) "截图防护（FLAG_SECURE）已启用。" else "截图防护（FLAG_SECURE）已关闭。",
            blocked = false,
            description = "FLAG_SECURE 可阻止系统截图、录屏与最近任务预览，但不能阻止外部相机拍摄屏幕，也不能保证阻止所有截图途径。",
            source = SecurityEvent.SOURCE_APP
        )
        recompute(System.currentTimeMillis())
    }

    // ---------------------------------------------------------------------
    // 用户操作：确认 / 暂时隐藏 / 清空
    // ---------------------------------------------------------------------

    /** 确认并归档：警告从活跃列表移除，对应事件记录标记为已确认。风险未被判定为解除。 */
    fun acknowledgeWarning(key: String) {
        val warning = _warnings.value.firstOrNull { it.key == key } ?: return
        _warnings.value = _warnings.value.filterNot { it.key == key }
        _hiddenWarnings.value = _hiddenWarnings.value - key
        markEventAcknowledged(warning)
        recompute(System.currentTimeMillis())
    }

    /** 暂时隐藏：只在 [HIDE_WARNING_DURATION_MS] 内不显示横幅，风险状态与历史记录都不受影响。 */
    fun hideWarning(key: String, now: Long = System.currentTimeMillis()) {
        _hiddenWarnings.value = _hiddenWarnings.value + (key to (now + HIDE_WARNING_DURATION_MS))
        recompute(now)
    }

    fun restoreWarning(key: String) {
        _hiddenWarnings.value = _hiddenWarnings.value - key
        recompute(System.currentTimeMillis())
    }

    fun clearHistory() {
        _events.value = emptyList()
        eventStore?.clear()
        recompute(System.currentTimeMillis())
    }

    /** 界面定时调用：处理隐藏到期、刷新"状态更新时间"。 */
    fun tick(now: Long = System.currentTimeMillis()) {
        if (now - lastPrivacyRefreshAt >= PRIVACY_REFRESH_INTERVAL_MS) {
            lastPrivacyRefreshAt = now
            refreshPrivacyState()
        }
        recompute(now)
    }

    // ---------------------------------------------------------------------
    // 屏幕共享 / 投屏
    // ---------------------------------------------------------------------

    /** 由 BaseMonitoredActivity 在 onStart 调用：注册 Android 15+ 的录制状态回调。 */
    fun attachScreenRecordingMonitor(activity: Activity) {
        ensureInitialized(activity)
        detachScreenRecordingMonitor()
        val monitor = ScreenRecordingMonitor(activity)
        recordingMonitor = monitor
        val registered = monitor.register { state ->
            onScreenRecordingStateChanged(ScreenRecordingClassifier.isRecording(state))
        }
        val snapshot = _state.value
        _state.value = snapshot.copy(
            displayShare = snapshot.displayShare.copy(
                recordingApiAvailable = monitor.isSupported,
                recordingNote = monitor.statusNote
            ),
            lastUpdated = System.currentTimeMillis()
        )
        if (!registered) {
            // 不支持或注册失败：保持「未知」，界面显示灰色，不使用模拟结果
            onScreenRecordingStateChanged(null)
        }
        recompute(System.currentTimeMillis())
    }

    fun detachScreenRecordingMonitor() {
        recordingMonitor?.unregister()
        recordingMonitor = null
    }

    /** 系统录制状态回调（只有 Android 15+ 的真实回调会调用到这里）。 */
    fun onScreenRecordingStateChanged(recording: Boolean?) {
        val snapshot = _state.value
        val previous = snapshot.displayShare.screenRecording
        _state.value = snapshot.copy(
            displayShare = snapshot.displayShare.copy(screenRecording = recording),
            lastUpdated = System.currentTimeMillis()
        )
        if (recording == null || previous == recording) {
            recompute(System.currentTimeMillis())
            return
        }
        val now = System.currentTimeMillis()
        if (recording) {
            raiseWarning(WarningFactory.screenRecording(now, started = true))
            recordEvent(
                category = EventCategory.SCREEN_RECORDING_STARTED,
                level = EventCategory.SCREEN_RECORDING_STARTED.defaultLevel,
                result = "系统回调报告：本应用所在屏幕正在被录制或共享（SCREEN_RECORDING_STATE_VISIBLE）。",
                blocked = false,
                description = "该回调由 Android 15（API 35）及以上系统提供，只说明屏幕正在被共享，" +
                    "不提供是哪个应用在录制，也不构成对任何应用的指控。",
                source = SOURCE_SCREEN_SHARE,
                timestamp = now
            )
        } else {
            resolveWarning(WarningFactory.KEY_SCREEN_RECORDING)
            recordEvent(
                category = EventCategory.SCREEN_RECORDING_STOPPED,
                level = EventCategory.SCREEN_RECORDING_STOPPED.defaultLevel,
                result = "系统回调报告：屏幕录制或共享状态已结束（SCREEN_RECORDING_STATE_NOT_VISIBLE）。",
                blocked = false,
                description = "录制状态已由系统回调确认结束，对应的红色提示按规则转为历史记录。",
                source = SOURCE_SCREEN_SHARE,
                timestamp = now
            )
        }
        recompute(now)
    }

    /** 显示设备扫描结果（投屏 / 外接显示的间接线索）。 */
    fun onDisplayShareChanged(info: DisplayShareInfo) {
        val snapshot = _state.value
        val previous = snapshot.displayShare
        val now = System.currentTimeMillis()
        val changed = !previous.displayScanOk || previous.extraDisplays != info.extraDisplays
        _state.value = snapshot.copy(
            displayShare = previous.copy(
                displayCount = info.displayCount,
                descriptions = info.descriptions,
                extraDisplays = info.extraDisplays,
                displayScanOk = info.scanOk,
                note = info.note,
                lastDisplayChangeAt = if (changed) now else previous.lastDisplayChangeAt
            ),
            lastUpdated = now
        )
        if (!changed) {
            recompute(now)
            return
        }
        if (info.extraDisplays.isEmpty()) {
            resolveWarning(WarningFactory.KEY_DISPLAY_SHARE)
            if (previous.extraDisplays.isNotEmpty()) {
                recordEvent(
                    category = EventCategory.SCREEN_SHARE_DISPLAY_REMOVED,
                    level = EventCategory.SCREEN_SHARE_DISPLAY_REMOVED.defaultLevel,
                    result = "之前检测到的额外显示设备已移除，当前只剩默认显示设备。",
                    blocked = false,
                    description = "额外的显示设备已消失，黄色提示按规则转为历史记录。",
                    source = SOURCE_SCREEN_SHARE,
                    timestamp = now
                )
            }
        } else {
            raiseWarning(WarningFactory.extraDisplay(now, info.extraDisplays))
            recordEvent(
                category = EventCategory.SCREEN_SHARE_DISPLAY_ADDED,
                level = EventCategory.SCREEN_SHARE_DISPLAY_ADDED.defaultLevel,
                result = "系统当前报告 " + info.displayCount + " 个有效显示设备，其中非默认显示：" +
                    info.extraDisplays.joinToString("；") + "。",
                blocked = false,
                description = "额外的显示设备可能来自无线投屏、HDMI/DP 外接显示，也可能来自系统自带的虚拟显示（部分系统会常驻）。" +
                    "本应用无法区分，也无法确认屏幕上正在共享什么内容；该提示不是对某个应用的指控。",
                source = SOURCE_SCREEN_SHARE,
                timestamp = now
            )
        }
        recompute(now)
    }

    // ---------------------------------------------------------------------
    // 输入法
    // ---------------------------------------------------------------------

    /** 输入法面板可见性（来自窗口 WindowInsets 回调，可靠）。 */
    fun onImeVisibility(visible: Boolean) {
        val snapshot = _state.value
        val visibility = if (visible) ImeVisibility.VISIBLE else ImeVisibility.HIDDEN
        if (snapshot.ime.visibility == visibility) return
        _state.value = snapshot.copy(
            ime = snapshot.ime.copy(visibility = visibility),
            lastUpdated = System.currentTimeMillis()
        )
        recompute(System.currentTimeMillis())
    }

    /** 输入法状态刷新（默认输入法、已启用列表、子类型）。 */
    fun onImeSnapshot(imeSnapshot: ImeSnapshot) {
        val snapshot = _state.value
        val previous = snapshot.ime
        val merged = imeSnapshot.copy(
            visibility = previous.visibility,
            lastChangedAt = previous.lastChangedAt
        )
        val changed = previous.readable && merged.readable &&
            previous.defaultImeId.isNotEmpty() && merged.defaultImeId.isNotEmpty() &&
            previous.defaultImeId != merged.defaultImeId
        val now = System.currentTimeMillis()
        _state.value = snapshot.copy(
            ime = merged.copy(lastChangedAt = if (changed) now else merged.lastChangedAt),
            lastUpdated = now
        )
        if (changed) {
            raiseWarning(
                WarningFactory.imeChanged(
                    now = now,
                    previous = previous.defaultImeLabel,
                    current = merged.defaultImeLabel,
                    currentIsSystem = merged.defaultImeIsSystem
                )
            )
            recordEvent(
                category = EventCategory.IME_DEFAULT_CHANGED,
                level = EventCategory.IME_DEFAULT_CHANGED.defaultLevel,
                result = "默认输入法由 " + previous.defaultImeId + " 变更为 " + merged.defaultImeId + "。",
                blocked = false,
                description = "系统默认输入法发生变化。输入法在系统设计上可以读取输入框中键入的内容，" +
                    "本应用无法检测它是否记录或上传这些内容；如果你没有主动切换输入法，请在系统设置中检查。",
                source = SOURCE_IME,
                timestamp = now
            )
        }
        val assessment = ImeClassifier.assess(
            packageName = merged.defaultImePackage,
            isSystemApp = merged.defaultImeIsSystem,
            enabledCount = merged.enabledImeCount
        )
        if (assessment.isThirdParty == true && thirdPartyImeLogged != merged.defaultImePackage) {
            thirdPartyImeLogged = merged.defaultImePackage
            recordEvent(
                category = EventCategory.IME_THIRD_PARTY,
                level = EventCategory.IME_THIRD_PARTY.defaultLevel,
                result = assessment.title + "（" + merged.defaultImePackage + "）",
                blocked = false,
                description = assessment.detail,
                source = SOURCE_IME,
                timestamp = now
            )
        }
        recompute(now)
    }

    /** 已启用输入法列表（用于界面展示，不写入事件记录）。 */
    fun enabledImeDescriptions(): List<String> = imeMonitor?.enabledImeDescriptions() ?: emptyList()

    // ---------------------------------------------------------------------
    // 剪切板
    // ---------------------------------------------------------------------

    /**
     * 剪切板发生变化（只携带元数据，从不携带内容）。
     *
     * 分类结果由 [ClipboardClassifier] 决定：不可读 -> 灰色未知；敏感内容 -> 黄色；本应用写入 -> 正常。
     */
    fun onClipboardChange(change: ClipboardChange) {
        val snapshot = _state.value
        val now = change.timestamp
        val assessment = ClipboardClassifier.assess(
            mimeTypes = change.mimeTypes,
            sensitive = change.sensitive,
            fromSelf = change.fromSelf,
            descriptionReadable = change.descriptionReadable
        )
        _state.value = snapshot.copy(
            clipboard = ClipboardSnapshot(
                lastChangedAt = now,
                changeCount = snapshot.clipboard.changeCount + 1,
                descriptionReadable = change.descriptionReadable,
                mimeTypes = change.mimeTypes,
                sensitive = change.sensitive,
                fromSelf = change.fromSelf,
                note = assessment.detail
            ),
            lastUpdated = now
        )
        recordEvent(
            category = assessment.category,
            level = assessment.level,
            result = assessment.headline,
            blocked = false,
            description = assessment.detail,
            source = SOURCE_CLIPBOARD,
            timestamp = now
        )
        if (change.sensitive) {
            raiseWarning(WarningFactory.clipboardSensitive(now, change.mimeTypes))
        } else {
            resolveWarning(WarningFactory.KEY_CLIPBOARD_SENSITIVE)
        }
        recompute(now)
    }

    // ---------------------------------------------------------------------
    // 输入来源（键入 / 粘贴）实时反馈
    // ---------------------------------------------------------------------

    /**
     * 输入框每次内容变化都会调用这里（实时）。
     *
     * 只接收「通道 + 长度」，不接收内容本身；只有粘贴/拖拽/来源未知才会写入事件记录，
     * 键入不写记录（否则会瞬间刷满历史）。
     */
    fun onInputObserved(observation: InputObservation) {
        val snapshot = _state.value
        val previous = snapshot.inputOrigin
        val origin = observation.origin
        val updated = previous.copy(
            origin = origin,
            lastChangeAt = observation.timestamp,
            lastInsertedLength = observation.insertedLength,
            currentLength = observation.currentLength,
            containsPasteNow = observation.containsPasteNow,
            typedCount = previous.typedCount + if (origin == InputOrigin.TYPED) 1 else 0,
            pastedCount = previous.pastedCount + if (origin == InputOrigin.PASTED) 1 else 0,
            draggedCount = previous.draggedCount + if (origin == InputOrigin.DRAGGED) 1 else 0,
            unknownCount = previous.unknownCount + if (origin == InputOrigin.UNKNOWN_SOURCE) 1 else 0
        )
        _state.value = snapshot.copy(
            inputOrigin = updated,
            lastUpdated = observation.timestamp
        )

        when (origin) {
            InputOrigin.PASTED -> recordEvent(
                category = EventCategory.INPUT_PASTED,
                level = EventCategory.INPUT_PASTED.defaultLevel,
                result = "输入框内容由系统粘贴操作插入，本次插入 " + observation.insertedLength + " 个字符。",
                blocked = false,
                description = "粘贴通过系统粘贴通道（长按菜单 / 浮动工具栏 / Ctrl+V）完成，内容来自系统剪贴板。" +
                    "本应用不读取剪贴板内容，只记录「发生了粘贴」；输入法自带剪贴板插入的内容走输入法通道，" +
                    "会被判定为键入，不在本记录范围内。",
                source = SOURCE_INPUT,
                timestamp = observation.timestamp
            )

            InputOrigin.DRAGGED -> recordEvent(
                category = EventCategory.INPUT_DRAGGED,
                level = EventCategory.INPUT_DRAGGED.defaultLevel,
                result = "输入框内容由拖放操作插入，本次插入 " + observation.insertedLength + " 个字符。",
                blocked = false,
                description = "拖放不是系统粘贴操作，但同样不是键入，内容可能来自其他应用。",
                source = SOURCE_INPUT,
                timestamp = observation.timestamp
            )

            InputOrigin.UNKNOWN_SOURCE -> recordEvent(
                category = EventCategory.INPUT_UNKNOWN_SOURCE,
                level = EventCategory.INPUT_UNKNOWN_SOURCE.defaultLevel,
                result = "输入框内容发生变化，但既不经过输入法通道，也没有触发系统粘贴操作。",
                blocked = false,
                description = "无法判断来源，可能是自动填充（密码管理器）、拖拽、无障碍服务，或其他应用/系统组件写入。" +
                    "本应用不会把它判定为粘贴。",
                source = SOURCE_INPUT,
                timestamp = observation.timestamp
            )

            InputOrigin.NONE,
            InputOrigin.TYPED,
            InputOrigin.PROGRAMMATIC,
            InputOrigin.CLEARED -> Unit
        }
        recompute(observation.timestamp)
    }

    /** 由界面调用：把文本写入剪切板（会被标记为本应用写入，不产生「外部修改」误报）。 */
    fun copyToClipboard(label: String, text: String): Boolean =
        clipboardMonitor?.writeText(label, text) ?: false

    /** 由界面调用：写入测试内容，用于验证剪切板检测链路确实生效。 */
    fun writeClipboardTest(sensitive: Boolean): Boolean =
        clipboardMonitor?.writeTestClip(sensitive) ?: false

    /** 立即刷新输入法与显示设备状态。 */
    fun refreshPrivacyState() {
        if (!initialized) return
        imeMonitor?.let { onImeSnapshot(it.snapshot()) }
        displayMonitor?.let { onDisplayShareChanged(it.snapshot()) }
    }

    private fun startClipboardObservation() {
        clipboardMonitor?.register { change -> onClipboardChange(change) }
    }

    private fun stopClipboardObservation() {
        clipboardMonitor?.unregister()
    }

    // ---------------------------------------------------------------------
    // Root / 系统完整性检测
    // ---------------------------------------------------------------------

    /** 切换增强检测模式（默认关闭；开启后才会展示权限申请入口与增强检查项）。 */
    fun setEnhancedMode(enabled: Boolean) {
        val current = _state.value
        if (current.enhancedMode == enabled) return
        settings?.enhancedDetectionEnabled = enabled
        _state.value = current.copy(
            enhancedMode = enabled,
            lastUpdated = System.currentTimeMillis()
        )
        refreshRootState()
    }

    /** 切换增强模式下的主动 su 提权探测（默认关闭，防止意外弹出 Root 管理器授权框）。 */
    fun setAllowActiveSuProbe(allowed: Boolean) {
        val current = _state.value
        if (current.allowActiveSuProbe == allowed) return
        settings?.allowActiveSuProbe = allowed
        _state.value = current.copy(
            allowActiveSuProbe = allowed,
            lastUpdated = System.currentTimeMillis()
        )
        if (current.enhancedMode) {
            refreshRootState()
        }
    }

    /**
     * 触发一次 root 与虚拟化环境检测（异步）。
     *
     * 检查包含文件扫描、EGL/Keystore 探针以及 getprop / RootBeer 调用，放到后台单线程执行，
     * 结果回到主线程更新状态；若检查进行中再次触发，会在当前轮结束后自动补跑一次。
     */
    fun refreshRootState() {
        val context = appContext ?: return
        if (rootCheckInFlight) {
            rootRefreshPending = true
            return
        }
        rootCheckInFlight = true
        rootRefreshPending = false
        val snapshot = _state.value
        val config = EnhancedDetectionConfig(
            enabled = snapshot.enhancedMode,
            allowActiveSuProbe = snapshot.enhancedMode && snapshot.allowActiveSuProbe
        )
        _state.value = snapshot.copy(
            root = snapshot.root.copy(checking = true),
            lastUpdated = System.currentTimeMillis()
        )
        rootExecutor.execute {
            val sharedProps = try {
                SystemPropReader.readAllProps()
            } catch (_: Throwable) {
                emptyMap()
            }
            val rootResults = try {
                RootDetector(context).run(config, sharedProps)
            } catch (_: Throwable) {
                emptyList()
            }
            val envResults = try {
                EnvironmentDetector(context).run(config, sharedProps)
            } catch (_: Throwable) {
                emptyList()
            }
            mainHandler.post {
                applyRootResults(rootResults, config.enabled)
                applyEnvironmentResults(envResults, config.enabled)
                if (rootRefreshPending) {
                    rootRefreshPending = false
                    refreshRootState()
                }
            }
        }
    }

    private fun applyRootResults(results: List<RootCheckResult>, enhancedMode: Boolean) {
        rootCheckInFlight = false
        val now = System.currentTimeMillis()
        val assessment = RootAssessmentEvaluator.evaluate(results)
        val previous = _state.value.root
        val hadChecked = previous.lastCheckAt > 0L && previous.checkedCount > 0

        _state.value = _state.value.copy(
            root = RootSnapshot(
                results = results,
                level = assessment.level,
                title = assessment.title,
                detail = assessment.detail,
                strongHits = assessment.strongHits,
                mediumHits = assessment.mediumHits,
                weakHits = assessment.weakHits,
                unavailable = assessment.unavailable,
                checkedCount = assessment.checkedCount,
                lastCheckAt = now,
                checking = false,
                enhancedMode = enhancedMode
            ),
            lastUpdated = now
        )
        if (results.isEmpty()) {
            recompute(now)
            return
        }

        val isRisk = assessment.level == RiskLevel.HIGH || assessment.level == RiskLevel.POTENTIAL
        val wasRisk = previous.level == RiskLevel.HIGH || previous.level == RiskLevel.POTENTIAL
        if (isRisk && (!hadChecked || !wasRisk || previous.level != assessment.level)) {
            raiseWarning(WarningFactory.rootDetected(now, assessment.title + "。" + assessment.detail))
            recordEvent(
                category = EventCategory.ROOT_DETECTED,
                level = assessment.level,
                result = assessment.title,
                blocked = false,
                description = assessment.detail,
                source = SOURCE_ROOT,
                timestamp = now
            )
        } else if (!isRisk && wasRisk) {
            resolveWarning(WarningFactory.KEY_ROOT)
            recordEvent(
                category = EventCategory.ROOT_STATE_CHANGED,
                level = EventCategory.ROOT_STATE_CHANGED.defaultLevel,
                result = "root 检测结论已变化：" + assessment.title,
                blocked = false,
                description = "本次重新检测未再发现 root 迹象。注意：这不等于设备未被 root，" +
                    "root 隐藏类工具可以让检查全部失效；本条只记录检测结果的客观变化。",
                source = SOURCE_ROOT,
                timestamp = now
            )
        }

        val debuggerConnected = results.any {
            it.id == RootCheckIds.DEBUGGER && it.status == RootCheckStatus.HIT
        }
        if (debuggerConnected && lastDebuggerConnected != true) {
            raiseWarning(WarningFactory.debuggerAttached(now))
            recordEvent(
                category = EventCategory.DEBUGGER_ATTACHED,
                level = EventCategory.DEBUGGER_ATTACHED.defaultLevel,
                result = "检测到调试器已连接本应用进程。",
                blocked = false,
                description = "调试器可以读写本进程内存，也可以绕过本应用的检测与防护逻辑。" +
                    "若你正在用 Android Studio 调试，这属于预期行为。",
                source = SOURCE_ROOT,
                timestamp = now
            )
        } else if (!debuggerConnected) {
            resolveWarning(WarningFactory.KEY_DEBUGGER)
        }
        lastDebuggerConnected = debuggerConnected

        recompute(now)
    }

    /** 立即刷新虚拟化环境检测（与 root 检测走同一条后台队列）。 */
    fun refreshEnvironmentState() {
        refreshRootState()
    }

    private fun applyEnvironmentResults(results: List<EnvCheckResult>, enhancedMode: Boolean) {
        if (results.isEmpty()) return
        val now = System.currentTimeMillis()
        val assessment = EnvironmentAssessmentEvaluator.evaluate(results)
        val previous = _state.value.environment
        val hadChecked = previous.lastCheckAt > 0L && previous.checkedCount > 0

        _state.value = _state.value.copy(
            environment = EnvironmentSnapshot(
                results = results,
                level = assessment.level,
                title = assessment.title,
                detail = assessment.detail,
                strongHits = assessment.strongHits,
                mediumHits = assessment.mediumHits,
                weakHits = assessment.weakHits,
                unavailable = assessment.unavailable,
                checkedCount = assessment.checkedCount,
                lastCheckAt = now,
                enhancedMode = enhancedMode
            ),
            lastUpdated = now
        )

        val isRisk = assessment.level == RiskLevel.POTENTIAL || assessment.level == RiskLevel.NOTICE
        val wasRisk = previous.level == RiskLevel.POTENTIAL || previous.level == RiskLevel.NOTICE
        if (isRisk && (!hadChecked || previous.level != assessment.level)) {
            raiseWarning(WarningFactory.virtualEnvironment(now, assessment.title + "。" + assessment.detail))
            recordEvent(
                category = EventCategory.VM_ENVIRONMENT_DETECTED,
                level = assessment.level,
                result = assessment.title,
                blocked = false,
                description = assessment.detail,
                source = SOURCE_ENVIRONMENT,
                timestamp = now
            )
        } else if (!isRisk && wasRisk) {
            resolveWarning(WarningFactory.KEY_ENVIRONMENT)
            recordEvent(
                category = EventCategory.VM_ENVIRONMENT_CLEARED,
                level = EventCategory.VM_ENVIRONMENT_CLEARED.defaultLevel,
                result = "本次检测未再发现虚拟化环境特征：" + assessment.title,
                blocked = false,
                description = "注意：未检测到不等于设备一定是物理机，定制镜像与隐蔽虚拟化同样可以让检查失效。",
                source = SOURCE_ENVIRONMENT,
                timestamp = now
            )
        }
        recompute(now)
    }

    // ---------------------------------------------------------------------
    // 窗口模式 / 无障碍服务（v1.6.0）
    // ---------------------------------------------------------------------

    /** 窗口模式变化（由 Activity 的 onResume / 多窗口回调上报）。 */
    fun onWindowModeChanged(mode: WindowMode) {
        val snapshot = _state.value
        val previous = snapshot.deviceBehavior.windowMode
        if (previous == mode) return
        val now = System.currentTimeMillis()
        _state.value = snapshot.copy(
            deviceBehavior = snapshot.deviceBehavior.copy(windowMode = mode, lastUpdatedAt = now),
            lastUpdated = now
        )
        if (previous != WindowMode.UNKNOWN && previous != mode) {
            val entering = mode != WindowMode.FULLSCREEN
            recordEvent(
                category = EventCategory.WINDOW_MODE_CHANGED,
                level = if (entering) EventCategory.WINDOW_MODE_CHANGED.defaultLevel else RiskLevel.NORMAL,
                result = "窗口模式：" + previous.label + " → " + mode.label + "。",
                blocked = false,
                description = "窗口模式是系统公开 API 报告的中性状态，不代表异常；" +
                    "但在分屏或画中画下，本应用界面可能同时被其他窗口看到。",
                source = SOURCE_DEVICE_BEHAVIOR,
                timestamp = now
            )
        }
        recompute(now)
    }

    /** 无障碍服务列表刷新。 */
    fun onAccessibilitySnapshot(snapshot: AccessibilitySnapshot) {
        val current = _state.value.deviceBehavior.accessibility
        if (current == snapshot) return
        val now = System.currentTimeMillis()
        _state.value = _state.value.copy(
            deviceBehavior = _state.value.deviceBehavior.copy(accessibility = snapshot, lastUpdatedAt = now),
            lastUpdated = now
        )
        if (snapshot.readable && snapshot.enabledCount > 0) {
            recordEvent(
                category = EventCategory.ACCESSIBILITY_ENABLED,
                level = EventCategory.ACCESSIBILITY_ENABLED.defaultLevel,
                result = "检测到 " + snapshot.enabledCount + " 个已启用的无障碍服务：" +
                    snapshot.serviceLabels.joinToString("；"),
                blocked = false,
                description = "无障碍服务在系统设计上可以读取屏幕内容、模拟点击与输入。" +
                    "本应用只能看到「哪些服务已启用」，看不到它们在做什么，也无法限制其行为；" +
                    "屏幕阅读器等合法用途同样会出现此提示。",
                source = SOURCE_DEVICE_BEHAVIOR,
                timestamp = now
            )
        }
        recompute(now)
    }

    /** 立即刷新无障碍服务状态（与 root 检测共用后台队列）。 */
    fun refreshDeviceBehavior() {
        val context = appContext ?: return
        rootExecutor.execute {
            val snapshot = try {
                DeviceBehaviorMonitor(context).readAccessibility()
            } catch (t: Throwable) {
                AccessibilitySnapshot(readable = false, note = "读取失败：" + t.javaClass.simpleName)
            }
            mainHandler.post { onAccessibilitySnapshot(snapshot) }
        }
    }

    // ---------------------------------------------------------------------
    // 内部实现
    // ---------------------------------------------------------------------

    private fun raiseWarning(warning: ActiveWarning) {
        val existing = _warnings.value
        _warnings.value = existing.filterNot { it.key == warning.key } + warning
        // 新的风险事件应当立即重新可见
        if (_hiddenWarnings.value.containsKey(warning.key)) {
            _hiddenWarnings.value = _hiddenWarnings.value - warning.key
        }
    }

    private fun resolveWarning(key: String) {
        val existing = _warnings.value
        if (existing.none { it.key == key }) return
        _warnings.value = existing.filterNot { it.key == key }
        _hiddenWarnings.value = _hiddenWarnings.value - key
    }

    private fun markEventAcknowledged(warning: ActiveWarning) {
        val current = _events.value
        val index = current.indexOfLast { it.category == warning.category && it.timestamp <= warning.raisedAt + 1 }
        if (index < 0) return
        val updated = current.toMutableList()
        updated[index] = updated[index].copy(acknowledged = true)
        _events.value = updated
        eventStore?.save(updated)
    }

    private fun recordEvent(
        category: EventCategory,
        level: RiskLevel,
        result: String,
        blocked: Boolean,
        description: String,
        source: String,
        timestamp: Long = System.currentTimeMillis()
    ) {
        val candidate = SecurityEvent(
            id = nextEventId,
            timestamp = timestamp,
            category = category,
            level = level,
            result = result,
            blocked = blocked,
            description = description,
            source = source
        )
        val current = _events.value
        val updated = EventLogPolicy.apply(current, candidate)
        if (updated === current) return // 命中去重窗口，不产生重复记录
        nextEventId += 1
        _events.value = updated
        eventStore?.save(updated)
        recompute(timestamp)
    }

    private fun recompute(now: Long) {
        val activeHidden = _hiddenWarnings.value
        val expired = activeHidden.filterValues { it <= now }.keys
        if (expired.isNotEmpty()) {
            _hiddenWarnings.value = activeHidden - expired
        }
        _overall.value = StatusEvaluator.evaluate(
            state = _state.value,
            warnings = _warnings.value,
            hiddenKeys = _hiddenWarnings.value.keys.toSet(),
            now = now
        )
    }

    private fun simpleName(activity: Activity): String = activity.javaClass.simpleName

    private const val SOURCE_SCREEN_SHARE = "屏幕共享检测"
    private const val SOURCE_IME = "输入法检测"
    private const val SOURCE_CLIPBOARD = "剪切板检测"
    private const val SOURCE_INPUT = "输入来源检测"
    private const val SOURCE_ROOT = "Root 检测"
    private const val SOURCE_ENVIRONMENT = "虚拟化环境检测"
    private const val SOURCE_DEVICE_BEHAVIOR = "窗口与辅助功能检测"

    /** 供界面显示"最近一次事件"。 */
    fun latestEvent(): SecurityEvent? = _events.value.lastOrNull()

    /** 供界面显示检测范围说明。 */
    fun scopeLabel(scope: DetectionScope): String = scope.label
}
