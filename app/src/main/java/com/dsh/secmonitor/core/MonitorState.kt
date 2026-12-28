package com.dsh.secmonitor.core

/** 窗口焦点状态。UNKNOWN 表示尚未收到焦点回调，不能假设为"有焦点"。 */
enum class FocusState(val label: String) {
    UNKNOWN("尚未确认"),
    FOCUSED("已获得焦点"),
    UNFOCUSED("已失去焦点")
}

/**
 * 触摸遮挡判定结果（仅针对某一次触摸事件）。
 *
 * 注意：NO_EVENT 与 UNSUPPORTED 都属于"无法判断"，必须以灰色呈现，
 * 不能显示为绿色"安全"，也不能显示为红色"风险"。
 */
enum class ObscurationStatus(val label: String, val level: RiskLevel) {
    /** 应用启动后还没有产生过可判断的触摸事件。 */
    NO_EVENT("暂无可判断的触摸事件", RiskLevel.UNKNOWN),

    /** 系统在本次触摸事件中没有报告任何遮挡标志。 */
    CLEAR("当前事件未报告遮挡", RiskLevel.NORMAL),

    /** 已检测到部分遮挡标志（API 29+）。 */
    PARTIALLY_OBSCURED("已检测到部分遮挡标志", RiskLevel.POTENTIAL),

    /** 已检测到完全遮挡标志。 */
    FULLY_OBSCURED("已检测到完全遮挡标志", RiskLevel.HIGH),

    /** 当前系统版本不提供遮挡标志。 */
    UNSUPPORTED("当前系统不报告遮挡标志", RiskLevel.UNKNOWN)
}

/** 最近一次触摸事件的快照。 */
data class TouchSnapshot(
    val status: ObscurationStatus = ObscurationStatus.NO_EVENT,
    val timestamp: Long = 0L,
    val actionLabel: String = "—",
    val flags: Int = 0,
    val activity: String = "—",
    val blockedCount: Int = 0
)

/**
 * 虚拟化环境（虚拟机 / 模拟器）检测快照。
 */
data class EnvironmentSnapshot(
    val results: List<EnvCheckResult> = emptyList(),
    val level: RiskLevel = RiskLevel.UNKNOWN,
    val title: String = "尚未执行虚拟化环境检测",
    val detail: String = "",
    val strongHits: Int = 0,
    val mediumHits: Int = 0,
    val weakHits: Int = 0,
    val unavailable: Int = 0,
    val checkedCount: Int = 0,
    val lastCheckAt: Long = 0L,
    val enhancedMode: Boolean = false
)

/**
 * Root / 系统完整性检测快照。
 *
 * 只保存检查结果与结论，不做任何缓存推断：每次重新检测都会整体替换。
 */
data class RootSnapshot(
    val results: List<RootCheckResult> = emptyList(),
    val level: RiskLevel = RiskLevel.UNKNOWN,
    val title: String = "尚未执行 root 检测",
    val detail: String = "",
    val strongHits: Int = 0,
    val mediumHits: Int = 0,
    val weakHits: Int = 0,
    val unavailable: Int = 0,
    val checkedCount: Int = 0,
    val lastCheckAt: Long = 0L,
    val checking: Boolean = false,
    val enhancedMode: Boolean = false
)

/**
 * 输入来源（键入 / 粘贴）的实时快照。
 *
 * 只记录「通道」与长度，不记录输入内容本身。
 */
data class InputOriginSnapshot(
    val origin: InputOrigin = InputOrigin.NONE,
    val lastChangeAt: Long = 0L,
    val lastInsertedLength: Int = 0,
    val currentLength: Int = 0,
    /** 当前文本中是否仍然存在被标记为「粘贴片段」的部分（基于文本中的标记，而不是历史推断）。 */
    val containsPasteNow: Boolean = false,
    val typedCount: Int = 0,
    val pastedCount: Int = 0,
    val draggedCount: Int = 0,
    val unknownCount: Int = 0,
    val note: String = ""
)

/** 输入法面板可见性。UNKNOWN 表示尚未收到窗口 inset 回调，不能假设为「不可见」。 */
enum class ImeVisibility(val label: String) {
    UNKNOWN("尚未确认"),
    VISIBLE("输入法面板已显示"),
    HIDDEN("输入法面板未显示")
}

/**
 * 当前输入法（IME）状态快照。
 *
 * 说明：这里显示的是**系统默认输入法**。Android 11 起允许按应用单独选择输入法，
 * 普通应用无法可靠查询「正在服务当前输入框的那个输入法」，因此对不确定的部分保持未知。
 */
data class ImeSnapshot(
    val defaultImeId: String = "",
    val defaultImePackage: String = "",
    val defaultImeLabel: String = "",
    /** true = 系统预装；false = 第三方；null = 无法确认。 */
    val defaultImeIsSystem: Boolean? = null,
    val enabledImeCount: Int = 0,
    val thirdPartyImePackages: List<String> = emptyList(),
    val currentSubtypeLabel: String? = null,
    val visibility: ImeVisibility = ImeVisibility.UNKNOWN,
    val lastChangedAt: Long = 0L,
    /** 是否成功读取到系统输入法信息。 */
    val readable: Boolean = false,
    val note: String = ""
)

/**
 * 剪切板最近一次变化。
 *
 * 只保存元数据（MIME 类型、是否被标记为敏感），**从不保存内容**：
 * 本应用不调用 getPrimaryClip()，因此不持有也不会记录用户复制的内容。
 */
data class ClipboardSnapshot(
    val lastChangedAt: Long = 0L,
    val changeCount: Int = 0,
    val descriptionReadable: Boolean = false,
    val mimeTypes: List<String> = emptyList(),
    val sensitive: Boolean = false,
    val fromSelf: Boolean = false,
    val note: String = ""
)

/** 屏幕共享 / 投屏相关状态。 */
data class DisplayShareSnapshot(
    val displayCount: Int = 0,
    val descriptions: List<String> = emptyList(),
    val extraDisplays: List<String> = emptyList(),
    val displayScanOk: Boolean = false,
    /** 系统是否支持录制状态回调（Android 15 / API 35 及以上）。 */
    val recordingApiAvailable: Boolean = false,
    /** null = 尚未上报/无法判断；true = 系统报告正在录制或共享本屏幕。 */
    val screenRecording: Boolean? = null,
    val recordingNote: String = "",
    val lastDisplayChangeAt: Long = 0L,
    val note: String = ""
) {
    val hasExtraDisplay: Boolean get() = extraDisplays.isNotEmpty()
}

/**
 * 应用运行时的可观测状态。所有字段都来自真实的系统回调，
 * 没有观测到的内容一律保持"未知"，不使用推测值填充。
 */
/**
 * 窗口 / 无障碍 / 离屏统计的快照（v1.6.0）。
 */
data class DeviceBehaviorSnapshot(
    val accessibility: AccessibilitySnapshot = AccessibilitySnapshot(),
    val windowMode: WindowMode = WindowMode.UNKNOWN,
    val session: SessionSwitchStats = SessionSwitchStats(),
    val lastUpdatedAt: Long = 0L
)

data class MonitorState(
    /** 是否已经收到过生命周期回调。 */
    val lifecycleReady: Boolean = false,
    /** 当前处于 RESUMED 的 Activity 简单类名。 */
    val resumedActivity: String? = null,
    /** 当前正在启动/可见的 Activity 简单类名。 */
    val visibleActivity: String? = null,
    /** 已启动（started）的 Activity 数量，>0 视为前台。 */
    val startedActivityCount: Int = 0,
    val isInForeground: Boolean = false,
    val activityResumed: Boolean = false,
    val focusState: FocusState = FocusState.UNKNOWN,
    val touch: TouchSnapshot = TouchSnapshot(),
    /** 截图防护开关（全局设置，持久化保存）。 */
    val guardEnabled: Boolean = false,
    /** 当前页面实际是否已应用 FLAG_SECURE。 */
    val currentWindowSecure: Boolean = false,
    val currentWindowSecureActivity: String? = null,
    /** 系统是否支持官方截图事件检测 API（API 34+）。 */
    val captureDetectorSupported: Boolean = false,
    /** 回调当前是否已注册（registerScreenCaptureCallback 成功）。 */
    val captureDetectorRegistered: Boolean = false,
    /** 截图事件检测不可用的原因（用于灰色提示）。 */
    val captureDetectorNote: String = "",
    val captureCount: Int = 0,
    val lastCaptureAt: Long = 0L,
    /** 累计被拦截的遮挡触摸次数。 */
    val blockedTouchCount: Int = 0,
    /** 输入法状态（本次新增）。 */
    val ime: ImeSnapshot = ImeSnapshot(),
    /** 剪切板最近一次变化（本次新增）。 */
    val clipboard: ClipboardSnapshot = ClipboardSnapshot(),
    /** 屏幕共享 / 投屏状态（本次新增）。 */
    val displayShare: DisplayShareSnapshot = DisplayShareSnapshot(),
    /** 输入来源（键入 / 粘贴）实时状态（本次新增）。 */
    val inputOrigin: InputOriginSnapshot = InputOriginSnapshot(),
    /** Root / 系统完整性检测状态（本次新增）。 */
    val root: RootSnapshot = RootSnapshot(),
    /** 虚拟化环境检测状态（本次新增）。 */
    val environment: EnvironmentSnapshot = EnvironmentSnapshot(),
    /** 增强检测模式（默认关闭，不申请任何运行时权限）。 */
    val enhancedMode: Boolean = false,
    /** 增强模式下是否允许主动 su 提权探测（默认关闭，防止意外弹出授权框）。 */
    val allowActiveSuProbe: Boolean = false,
    /** 窗口 / 无障碍 / 离屏统计（v1.6.0）。 */
    val deviceBehavior: DeviceBehaviorSnapshot = DeviceBehaviorSnapshot(),
    val lastUpdated: Long = 0L
) {
    val hasTouchBaseline: Boolean get() = touch.status != ObscurationStatus.NO_EVENT
}
