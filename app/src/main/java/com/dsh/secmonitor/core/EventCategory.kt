package com.dsh.secmonitor.core

/**
 * 事件类别与其默认风险等级。
 *
 * 表中等级可在 [RiskConfig] 中统一调整（例如把"部分遮挡"提升为红色）。
 */
enum class EventCategory(
    val id: String,
    val displayName: String,
    val defaultLevel: RiskLevel,
    val scope: DetectionScope
) {
    APP_FOREGROUND("app_foreground", "应用回到前台", RiskLevel.NORMAL, DetectionScope.STATE),
    APP_BACKGROUND("app_background", "应用进入后台", RiskLevel.STATUS, DetectionScope.STATE),
    WINDOW_FOCUS_GAINED("window_focus_gained", "窗口重新获得焦点", RiskLevel.NORMAL, DetectionScope.STATE),
    WINDOW_FOCUS_LOST("window_focus_lost", "窗口失去焦点", RiskLevel.NOTICE, DetectionScope.STATE),

    TOUCH_FULLY_OBSCURED("touch_fully_obscured", "触摸事件报告完全遮挡", RiskLevel.HIGH, DetectionScope.EVENT),
    TOUCH_PARTIALLY_OBSCURED("touch_partially_obscured", "触摸事件报告部分遮挡", RiskLevel.POTENTIAL, DetectionScope.EVENT),
    TOUCH_CLEAN("touch_clean", "触摸事件未报告遮挡", RiskLevel.NORMAL, DetectionScope.EVENT),
    TOUCH_BLOCKED("touch_blocked", "遮挡触摸已被拦截", RiskLevel.HIGH, DetectionScope.EVENT),
    TOUCH_NO_EVENT("touch_no_event", "暂无可判断的触摸事件", RiskLevel.UNKNOWN, DetectionScope.EVENT),

    SCREEN_CAPTURE("screen_capture", "系统截图检测回调触发", RiskLevel.EVENT, DetectionScope.EVENT),
    SCREEN_CAPTURE_UNSUPPORTED("screen_capture_unsupported", "当前系统不支持截图事件检测", RiskLevel.CAPABILITY, DetectionScope.CAPABILITY),

    SCREENSHOT_GUARD_ON("screenshot_guard_on", "截图防护已启用", RiskLevel.GUARDED, DetectionScope.STATE),
    SCREENSHOT_GUARD_OFF("screenshot_guard_off", "截图防护已关闭", RiskLevel.GUARDED, DetectionScope.STATE),

    OVERLAY_UNKNOWN("overlay_unknown", "无法确认当前是否存在悬浮窗", RiskLevel.UNKNOWN, DetectionScope.CAPABILITY),
    CAPABILITY_LIMIT("capability_limit", "检测能力受限", RiskLevel.CAPABILITY, DetectionScope.CAPABILITY),

    // ---- 屏幕共享 / 投屏（本次新增）----
    SCREEN_RECORDING_STARTED("screen_recording_started", "系统报告屏幕正在被录制或共享", RiskLevel.EVENT, DetectionScope.EVENT),
    SCREEN_RECORDING_STOPPED("screen_recording_stopped", "屏幕录制或共享已结束", RiskLevel.NORMAL, DetectionScope.EVENT),
    SCREEN_SHARE_DISPLAY_ADDED("screen_share_display_added", "检测到额外的显示设备（疑似投屏或外接显示）", RiskLevel.NOTICE, DetectionScope.EVENT),
    SCREEN_SHARE_DISPLAY_REMOVED("screen_share_display_removed", "额外显示设备已移除", RiskLevel.NORMAL, DetectionScope.EVENT),

    // ---- 输入法（本次新增）----
    IME_DEFAULT_CHANGED("ime_default_changed", "默认输入法发生变化", RiskLevel.NOTICE, DetectionScope.STATE),
    IME_THIRD_PARTY("ime_third_party", "当前使用非系统预装输入法", RiskLevel.NOTICE, DetectionScope.STATE),

    // ---- 剪切板（本次新增）----
    CLIPBOARD_CHANGED("clipboard_changed", "剪切板内容发生变化", RiskLevel.NOTICE, DetectionScope.EVENT),
    CLIPBOARD_SENSITIVE("clipboard_sensitive", "剪切板中出现被标记为敏感的内容", RiskLevel.NOTICE, DetectionScope.EVENT),
    CLIPBOARD_UNREADABLE("clipboard_unreadable", "剪切板变化但内容描述不可读", RiskLevel.UNKNOWN, DetectionScope.EVENT),

    // ---- 输入来源（键入 / 粘贴）----
    INPUT_PASTED("input_pasted", "检测到粘贴输入", RiskLevel.NOTICE, DetectionScope.EVENT),
    INPUT_DRAGGED("input_dragged", "检测到拖拽输入", RiskLevel.NOTICE, DetectionScope.EVENT),
    INPUT_UNKNOWN_SOURCE("input_unknown_source", "输入内容来源未知", RiskLevel.UNKNOWN, DetectionScope.EVENT),

    // ---- Root / 系统完整性 ----
    ROOT_DETECTED("root_detected", "检测到 root 迹象", RiskLevel.HIGH, DetectionScope.STATE),
    ROOT_STATE_CHANGED("root_state_changed", "root 检测结论发生变化", RiskLevel.NOTICE, DetectionScope.STATE),
    DEBUGGER_ATTACHED("debugger_attached", "检测到调试器连接到本应用进程", RiskLevel.EVENT, DetectionScope.EVENT),
    VM_ENVIRONMENT_DETECTED("vm_environment_detected", "检测到虚拟机或模拟器特征", RiskLevel.POTENTIAL, DetectionScope.STATE),
    VM_ENVIRONMENT_CLEARED("vm_environment_cleared", "虚拟化环境特征不再被检出", RiskLevel.NOTICE, DetectionScope.STATE),

    // ---- 窗口 / 无障碍 / 离屏（v1.6.0）----
    ACCESSIBILITY_ENABLED("accessibility_enabled", "检测到已启用的无障碍服务", RiskLevel.NOTICE, DetectionScope.STATE),
    WINDOW_MODE_CHANGED("window_mode_changed", "窗口模式发生变化", RiskLevel.NOTICE, DetectionScope.STATE),
    SESSION_LEFT_APP("session_left_app", "应用离开前台（会话内计数）", RiskLevel.STATUS, DetectionScope.STATE);

    companion object {
        fun fromId(id: String?): EventCategory? = values().firstOrNull { it.id == id }
    }
}
