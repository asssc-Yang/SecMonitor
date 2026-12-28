package com.dsh.secmonitor.core

/** 顶部全局安全状态栏的数据。 */
data class OverallStatus(
    val level: RiskLevel,
    val title: String,
    /** 一句话补充说明（通常是风险原因或状态说明）。 */
    val detail: String,
    val reason: String,
    val measure: String,
    val scope: DetectionScope,
    val updatedAt: Long,
    /** 该结论来自一条被用户"暂时隐藏"的警告：横幅不显示，但风险并未解除。 */
    val hiddenByUser: Boolean = false
)

/**
 * 全局状态计算。纯函数，便于单元测试覆盖各种组合。
 *
 * 取值优先级：
 * 1. 未收到生命周期回调 -> 灰色"状态初始化中"（不能假设安全）；
 * 2. 应用不在前台 -> 灰色"应用不在前台"（明确不是悬浮窗风险）；
 * 3. 焦点状态未知 -> 灰色"窗口焦点状态未知"；
 * 4. 窗口失去焦点 -> 黄色"窗口焦点已变化"；
 * 5. 存在活跃风险警告（含被隐藏的）-> 取最严重的那条；
 * 6. 其余 -> 绿色"前台正常"。
 */
object StatusEvaluator {

    fun evaluate(state: MonitorState, warnings: List<ActiveWarning>, hiddenKeys: Set<String>, now: Long): OverallStatus {
        val base = baseStatus(state, now)
        val worst = warnings.maxByOrNull { it.level.severity } ?: return base
        if (worst.level.severity <= base.level.severity) return base
        return OverallStatus(
            level = worst.level,
            title = worst.title,
            detail = worst.reason,
            reason = worst.reason,
            measure = worst.measure,
            scope = worst.scope,
            updatedAt = worst.raisedAt,
            hiddenByUser = hiddenKeys.contains(worst.key)
        )
    }

    private fun baseStatus(state: MonitorState, now: Long): OverallStatus = when {
        !state.lifecycleReady -> OverallStatus(
            level = RiskLevel.UNKNOWN,
            title = "状态初始化中",
            detail = "尚未收到 Activity 生命周期回调，暂时无法判断应用当前的运行状态。",
            reason = "应用刚启动，检测模块还没有获得可判断的状态信息。",
            measure = "稍候片刻，状态会随生命周期回调自动更新。",
            scope = DetectionScope.STATE,
            updatedAt = now
        )

        !state.isInForeground -> OverallStatus(
            level = RiskLevel.STATUS,
            title = "应用不在前台",
            detail = "应用当前不可见，检测已暂停。这不代表发生了悬浮窗风险，也不代表环境一定安全。",
            reason = "所有 Activity 都已停止（started 数量为 0）。",
            measure = "返回应用后将自动恢复检测并刷新结果。",
            scope = DetectionScope.STATE,
            updatedAt = now
        )

        state.focusState == FocusState.UNKNOWN -> OverallStatus(
            level = RiskLevel.UNKNOWN,
            title = "窗口焦点状态未知",
            detail = "尚未收到 onWindowFocusChanged 回调，无法判断当前窗口是否拥有焦点。",
            reason = "缺少焦点回调信息，任何结论都只能是推测，因此不做判断。",
            measure = "稍候片刻或点击窗口区域，焦点状态即可被确认。",
            scope = DetectionScope.STATE,
            updatedAt = now
        )

        state.focusState == FocusState.UNFOCUSED -> OverallStatus(
            level = RiskLevel.NOTICE,
            title = "窗口焦点已变化",
            detail = "应用仍在前台可见，但当前窗口已失去焦点。焦点变化不能作为存在悬浮窗的证据。",
            reason = "系统弹窗、输入法、多窗口/分屏模式或切换到其他应用都会导致焦点变化。",
            measure = "若你未主动切换应用或呼出输入法，请留意是否有异常窗口；点击窗口恢复焦点后本提示会自动解除。",
            scope = DetectionScope.STATE,
            updatedAt = now
        )

        else -> OverallStatus(
            level = RiskLevel.NORMAL,
            title = "前台正常",
            detail = if (state.currentWindowSecure) {
                "应用在前台且当前窗口拥有焦点，当前页面已开启截图防护。"
            } else {
                "应用在前台且当前窗口拥有焦点，在已确认的检测范围内未发现风险。"
            },
            reason = "遮挡检测只在触摸事件发生时进行；普通应用无法枚举其他应用的悬浮窗，因此「是否存在悬浮窗」始终单独标注为灰色「无法确认」。",
            measure = "无需处理。出现黄色或红色提示时，请按提示内容确认后再继续。",
            scope = DetectionScope.STATE,
            updatedAt = now
        )
    }
}
