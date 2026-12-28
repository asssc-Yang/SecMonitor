package com.dsh.secmonitor.core

/**
 * 统一风险等级定义。
 *
 * 等级与"颜色 / 图标 / 文案"的映射集中在 [RiskConfig] 中，方便后续统一调整。
 *
 * 重要说明：红色表示"需要关注的风险事件"，并不等于认定某个应用或用户存在恶意行为。
 */
enum class RiskLevel(val id: String, val label: String, val severity: Int) {

    /** 绿色：当前应用处于预期运行状态，当前检测未发现已确认的风险。 */
    NORMAL("normal", "正常", 0),

    /** 蓝色：截图防护等"防护生效"状态。 */
    GUARDED("guarded", "防护状态", 1),

    /** 灰色：应用进入后台等状态变化。 */
    STATUS("status", "状态变化", 2),

    /** 灰色：当前系统不支持某项检测能力。 */
    CAPABILITY("capability", "能力限制", 2),

    /** 灰色：信息不足，无法判断。 */
    UNKNOWN("unknown", "未知", 3),

    /** 黄色/琥珀色：需要注意，但不足以判定为风险。 */
    NOTICE("notice", "需要注意", 4),

    /** 橙色：潜在风险（例如部分遮挡标志），可配置为红色。 */
    POTENTIAL("potential", "潜在风险", 5),

    /** 红色：高风险（例如完全遮挡标志）。 */
    HIGH("high", "高风险", 6),

    /** 红色：已发生的明确风险事件（例如系统截图回调触发）。 */
    EVENT("event", "风险事件", 6);

    /** 是否属于"需要用户关注"的等级（黄色及以上）。 */
    val needsAttention: Boolean get() = severity >= NOTICE.severity

    /** 是否属于"风险事件/高风险"等级（红色）。 */
    val isRisk: Boolean get() = severity >= POTENTIAL.severity

    companion object {
        fun fromId(id: String?): RiskLevel = values().firstOrNull { it.id == id } ?: UNKNOWN

        /** 取两个等级中更严重的一个，用于聚合状态。 */
        fun maxOf(a: RiskLevel, b: RiskLevel): RiskLevel = if (a.severity >= b.severity) a else b
    }
}
