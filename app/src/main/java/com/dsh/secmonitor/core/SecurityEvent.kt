package com.dsh.secmonitor.core

/**
 * 一条本地风险事件记录。默认仅保存在本机 SharedPreferences，不上传任何数据。
 */
data class SecurityEvent(
    /** 本地自增 ID，用于列表稳定标识。 */
    val id: Long,
    /** 事件实际发生时间（毫秒时间戳）。 */
    val timestamp: Long,
    /** 事件类别。 */
    val category: EventCategory,
    /** 风险等级（默认取 [EventCategory.defaultLevel]，可按检测结果调整）。 */
    val level: RiskLevel,
    /** 检测结果：本次检测实际观察到的内容。 */
    val result: String,
    /** 是否采取了拦截措施（只有真正拦截时才为 true）。 */
    val blocked: Boolean,
    /** 事件说明：为什么会记录这条事件、结论的适用范围。 */
    val description: String,
    /** 触发来源（Activity 简单类名或模块名）。 */
    val source: String,
    /** 用户是否已确认该事件。 */
    val acknowledged: Boolean = false
) {
    companion object {
        const val SOURCE_SYSTEM = "系统能力检测"
        const val SOURCE_APP = "应用生命周期"
    }
}
