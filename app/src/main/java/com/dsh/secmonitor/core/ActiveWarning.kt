package com.dsh.secmonitor.core

/**
 * 当前仍然"活跃"的风险警告。
 *
 * - [key] 用于去重：同一类警告只保留最新一条，避免提示轰炸。
 * - 警告只有两种结束方式：用户点击"确认并归档"，或对应的风险条件被重新验证为已解除。
 * - "暂时隐藏"只是不在横幅中显示，并不代表风险已解除（见 MonitorRepository.hiddenWarnings）。
 */
data class ActiveWarning(
    val key: String,
    val category: EventCategory,
    val level: RiskLevel,
    /** 醒目标题，例如"检测到遮挡风险"。 */
    val title: String,
    /** 风险原因：检测到的客观事实。 */
    val reason: String,
    /** 可采取的措施。 */
    val measure: String,
    val scope: DetectionScope,
    val raisedAt: Long,
    /** 是否真正执行了拦截（未拦截时必须为 false，界面不能显示"已拦截"）。 */
    val blocked: Boolean = false,
    /** 对应的事件记录 ID，便于从警告跳转到历史记录。 */
    val eventId: Long = 0L
)
