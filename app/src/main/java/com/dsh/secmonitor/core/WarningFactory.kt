package com.dsh.secmonitor.core

/**
 * 警告文案的唯一生成入口。
 *
 * 所有文案都遵循三条原则：
 * 1. 只描述系统实际报告的事实，不把推测写成结论；
 * 2. 明确说明结论的适用范围（事件级 / 持续状态 / 能力限制）；
 * 3. 只有在程序确实拦截了操作时才允许出现"已拦截"。
 */
object WarningFactory {

    const val KEY_FOCUS_LOST = "warn_focus_lost"
    const val KEY_TOUCH_FULL = "warn_touch_full"
    const val KEY_TOUCH_PARTIAL = "warn_touch_partial"
    const val KEY_SCREEN_CAPTURE = "warn_screen_capture"
    const val KEY_SCREEN_RECORDING = "warn_screen_recording"
    const val KEY_DISPLAY_SHARE = "warn_display_share"
    const val KEY_IME_CHANGED = "warn_ime_changed"
    const val KEY_CLIPBOARD_SENSITIVE = "warn_clipboard_sensitive"
    const val KEY_ROOT = "warn_root_detected"
    const val KEY_DEBUGGER = "warn_debugger_attached"
    const val KEY_ENVIRONMENT = "warn_virtual_environment"

    /** 虚拟化环境警告统一使用「潜在风险」等级（橙色）：环境异常，但不是攻击。 */
    private val EnvironmentWarningLevel = RiskLevel.POTENTIAL

    fun focusLost(now: Long): ActiveWarning = ActiveWarning(
        key = KEY_FOCUS_LOST,
        category = EventCategory.WINDOW_FOCUS_LOST,
        level = EventCategory.WINDOW_FOCUS_LOST.defaultLevel,
        title = "当前窗口已失去焦点",
        reason = "窗口焦点发生变化，但不能据此确认存在悬浮窗。系统弹窗、输入法、多窗口/分屏模式以及切换到其他应用都会导致焦点变化。",
        measure = "若你并未主动切换应用或呼出输入法，请留意屏幕上是否有异常窗口；确认环境可信后点击「确认并归档」。",
        scope = DetectionScope.STATE,
        raisedAt = now
    )

    fun touchObscured(
        now: Long,
        status: ObscurationStatus,
        flags: Int,
        blocked: Boolean,
        blockedCount: Int
    ): ActiveWarning {
        val fully = status == ObscurationStatus.FULLY_OBSCURED
        val title = if (fully) "检测到遮挡风险（完全遮挡）" else "检测到疑似遮挡触摸操作"
        val reasonText = buildString {
            append(if (fully) "系统在本次触摸事件上报告了完全遮挡标志" else "系统在本次触摸事件上报告了部分遮挡标志")
            append("（MotionEvent flags = 0x")
            append(Integer.toHexString(flags))
            append("）。这只能说明本次触摸可能被其他窗口遮挡，不能说明遮挡来自某个具体应用。")
        }
        val measureText = buildString {
            if (blocked) {
                append("为保护敏感操作，本次触摸已被拦截（累计拦截 ")
                append(blockedCount)
                append(" 次）。")
            } else {
                append("当前仅记录警告，未拦截本次触摸。")
            }
            append("请确认操作环境后再继续；本结论仅针对本次触摸事件，不代表持续监控结论。")
        }
        return ActiveWarning(
            key = if (fully) KEY_TOUCH_FULL else KEY_TOUCH_PARTIAL,
            category = if (fully) EventCategory.TOUCH_FULLY_OBSCURED else EventCategory.TOUCH_PARTIALLY_OBSCURED,
            level = if (fully) EventCategory.TOUCH_FULLY_OBSCURED.defaultLevel else EventCategory.TOUCH_PARTIALLY_OBSCURED.defaultLevel,
            title = title,
            reason = reasonText,
            measure = measureText,
            scope = DetectionScope.EVENT,
            raisedAt = now,
            blocked = blocked
        )
    }

    fun screenCapture(now: Long, guardEnabled: Boolean, count: Int): ActiveWarning = ActiveWarning(
        key = KEY_SCREEN_CAPTURE,
        category = EventCategory.SCREEN_CAPTURE,
        level = EventCategory.SCREEN_CAPTURE.defaultLevel,
        title = "检测到系统截图操作",
        reason = buildString {
            append("系统截图检测回调已触发（第 ")
            append(count)
            append(" 次）")
            append(if (guardEnabled) "，当前页面已开启截图防护。" else "，当前页面未开启截图防护。")
            append("该回调只告知发生了截图，不提供截图内容，也不能证明使用的是哪一种截图途径。")
        },
        measure = "请检查当前页面是否包含需要保护的内容。截图是否被阻止需要根据实际测试确认，不能仅凭回调推断；如需防止内容出现在截图中，请开启截图防护（FLAG_SECURE）。",
        scope = DetectionScope.EVENT,
        raisedAt = now
    )

    // ---------------------------------------------------------------------
    // 屏幕共享 / 投屏
    // ---------------------------------------------------------------------

    fun screenRecording(now: Long, started: Boolean): ActiveWarning = ActiveWarning(
        key = KEY_SCREEN_RECORDING,
        category = if (started) EventCategory.SCREEN_RECORDING_STARTED else EventCategory.SCREEN_RECORDING_STOPPED,
        level = if (started) EventCategory.SCREEN_RECORDING_STARTED.defaultLevel else EventCategory.SCREEN_RECORDING_STOPPED.defaultLevel,
        title = if (started) "系统报告屏幕正在被录制或共享" else "屏幕录制或共享已结束",
        reason = if (started) {
            "Android 15（API 35）及以上的系统回调报告：本应用所在屏幕的内容正在被录制、投屏或共享。" +
                "该回调只说明「屏幕正在被共享」，不提供是哪个应用在录制，也不构成对任何应用的指控。"
        } else {
            "系统回调报告：先前检测到的屏幕录制或共享状态已经结束。"
        },
        measure = if (started) {
            "请先停止输入密码等敏感操作；如需保护页面内容，可在主页开启截图防护（FLAG_SECURE），" +
                "但要注意截图防护无法阻止外部相机拍摄屏幕。"
        } else {
            "无需处理。该状态由系统回调确认，本次记录按规则转为历史记录。"
        },
        scope = DetectionScope.EVENT,
        raisedAt = now
    )

    fun extraDisplay(now: Long, displays: List<String>): ActiveWarning = ActiveWarning(
        key = KEY_DISPLAY_SHARE,
        category = EventCategory.SCREEN_SHARE_DISPLAY_ADDED,
        level = EventCategory.SCREEN_SHARE_DISPLAY_ADDED.defaultLevel,
        title = "检测到额外的显示设备",
        reason = "系统当前报告的非默认显示设备：" + displays.joinToString("；") +
            "。额外显示设备可能来自无线投屏、HDMI/DP 外接显示，也可能来自系统自带的虚拟显示（部分系统会常驻）。" +
            "本应用无法区分它们，也无法确认屏幕上正在共享什么内容。",
        measure = "如果你没有主动投屏或外接显示，请检查设备上是否运行着投屏/录屏类应用；" +
            "在确认环境可信之前，避免输入敏感信息。本提示只说明「看到了额外显示设备」，不是对某个应用的指控。",
        scope = DetectionScope.EVENT,
        raisedAt = now
    )

    // ---------------------------------------------------------------------
    // 输入法
    // ---------------------------------------------------------------------

    fun imeChanged(now: Long, previous: String, current: String, currentIsSystem: Boolean?): ActiveWarning = ActiveWarning(
        key = KEY_IME_CHANGED,
        category = EventCategory.IME_DEFAULT_CHANGED,
        level = EventCategory.IME_DEFAULT_CHANGED.defaultLevel,
        title = "默认输入法已发生变化",
        reason = "系统默认输入法由 " + previous + " 变更为 " + current + "。" +
            when (currentIsSystem) {
                true -> "当前输入法属于系统预装应用。"
                false -> "当前输入法不是系统预装应用。"
                null -> "无法确认当前输入法是否为系统预装应用。"
            } +
            "输入法在系统设计上可以读取你在输入框中键入的内容，本应用无法检测它是否记录或上传这些内容。",
        measure = "如果你没有主动切换输入法，请在系统设置中检查「语言和输入法」；" +
            "输入密码等敏感信息前，请确认当前输入法来源可信。",
        scope = DetectionScope.STATE,
        raisedAt = now
    )

    // ---------------------------------------------------------------------
    // 剪切板
    // ---------------------------------------------------------------------

    fun clipboardSensitive(now: Long, mimeTypes: List<String>): ActiveWarning = ActiveWarning(
        key = KEY_CLIPBOARD_SENSITIVE,
        category = EventCategory.CLIPBOARD_SENSITIVE,
        level = EventCategory.CLIPBOARD_SENSITIVE.defaultLevel,
        title = "剪切板中出现了被系统标记为敏感的内容",
        reason = "系统剪切板的内容发生变化，并被标记为敏感（EXTRA_IS_SENSITIVE），内容类型：" +
            (if (mimeTypes.isEmpty()) "未知类型" else mimeTypes.joinToString(", ")) +
            "。本应用只读取类型与敏感标记，从不读取剪切板内容。",
        measure = "请确认这次复制操作是否由你本人发起；" +
            "普通应用无法得知是哪个应用写入了剪切板，也无法检测有谁读取过剪切板，因此本提示不构成对任何应用的指控。",
        scope = DetectionScope.EVENT,
        raisedAt = now
    )

    // ---------------------------------------------------------------------
    // Root / 运行时完整性
    // ---------------------------------------------------------------------

    fun rootDetected(now: Long, summary: String): ActiveWarning = ActiveWarning(
        key = KEY_ROOT,
        category = EventCategory.ROOT_DETECTED,
        level = RiskLevel.HIGH,
        title = "检测到 root 迹象",
        reason = summary + " root 意味着设备可能已被获取最高权限；这并不必然代表设备被恶意利用（用户自己刷机 root 也会命中同样的证据），" +
            "但本应用的检测与防护（例如截图防护 FLAG_SECURE、遮挡触摸拦截）都可能被绕过，其它结论的可信度需要相应降低。",
        measure = "如果这台设备由你本人 root，且你清楚这一点，可以点击「确认并归档」；" +
            "如果不是你本人所为，建议在系统设置中检查是否安装了未知的 root 管理应用。" +
            "注意：root 检测只能尽力而为，关闭本条提示并不会改变设备已 root 的事实。",
        scope = DetectionScope.STATE,
        raisedAt = now
    )

    fun virtualEnvironment(now: Long, summary: String): ActiveWarning = ActiveWarning(
        key = KEY_ENVIRONMENT,
        category = EventCategory.VM_ENVIRONMENT_DETECTED,
        level = EnvironmentWarningLevel,
        title = "检测到虚拟机或模拟器特征",
        reason = summary +
            " 这本身不是攻击，但意味着：本应用的检测结论可能被宿主观察或干预，可信度需要相应降低；" +
            "虚拟化环境的硬件与属性往往不完整，传感器、电话、ABI 等相关结论也仅供参考。",
        measure = "如果你确实是在模拟器 / 虚拟机（例如 WSA）里测试本应用，这是预期结果；" +
            "如果这台设备本应是实体手机，请检查是否被安装了虚拟化/多开类工具。",
        scope = DetectionScope.STATE,
        raisedAt = now
    )

    fun debuggerAttached(now: Long): ActiveWarning = ActiveWarning(
        key = KEY_DEBUGGER,
        category = EventCategory.DEBUGGER_ATTACHED,
        level = RiskLevel.EVENT,
        title = "检测到调试器连接到本应用进程",
        reason = "系统报告有调试器已连接本应用进程（Debug.isDebuggerConnected）。" +
            "调试器可以读写本进程内存、查看运行数据，也可以绕过本应用的检测与防护逻辑。",
        measure = "如果你正在用 Android Studio 调试本应用，这是预期行为；" +
            "否则请断开 USB 调试、关闭开发者选项，并检查是否有未知的调试工具在运行。",
        scope = DetectionScope.EVENT,
        raisedAt = now
    )
}
