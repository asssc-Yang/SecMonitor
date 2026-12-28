package com.dsh.secmonitor.core

import android.content.Context
import androidx.annotation.ColorInt
import androidx.annotation.DrawableRes
import androidx.core.content.ContextCompat
import com.dsh.secmonitor.R

/** 一个风险等级的完整视觉配置（颜色 + 图标 + 文字标签）。 */
data class LevelStyle(
    @ColorInt val accent: Int,
    @ColorInt val container: Int,
    @ColorInt val onContainer: Int,
    @ColorInt val onAccent: Int,
    @DrawableRes val icon: Int,
    val label: String
)

/**
 * 风险等级视觉配置的唯一入口。
 *
 * 需求中"风险提示的颜色等级应通过配置统一管理"，因此所有颜色/图标/标签都在这里映射，
 * 修改这一处即可全局生效（例如把"部分遮挡"从橙色调整为红色）。
 */
object RiskConfig {

    /**
     * 是否把"部分遮挡"提升为红色高风险。
     * 默认 false -> 橙色"潜在风险"；置为 true -> 与完全遮挡同色（红色）。
     */
    const val ESCALATE_PARTIAL_TO_RED = false

    /** 图标：绿色对勾 / 琥珀警告 / 红色错误 / 灰色未知。 */
    @DrawableRes
    fun iconRes(level: RiskLevel): Int = when (level) {
        RiskLevel.NORMAL -> R.drawable.ic_status_ok
        RiskLevel.GUARDED -> R.drawable.ic_shield
        RiskLevel.NOTICE -> R.drawable.ic_status_warning
        RiskLevel.POTENTIAL -> if (ESCALATE_PARTIAL_TO_RED) R.drawable.ic_status_error else R.drawable.ic_status_warning
        RiskLevel.HIGH, RiskLevel.EVENT -> R.drawable.ic_status_error
        RiskLevel.STATUS, RiskLevel.UNKNOWN, RiskLevel.CAPABILITY -> R.drawable.ic_status_unknown
    }

    private fun effectiveLevel(level: RiskLevel): RiskLevel =
        if (level == RiskLevel.POTENTIAL && ESCALATE_PARTIAL_TO_RED) RiskLevel.HIGH else level

    @ColorInt
    fun accentColor(context: Context, level: RiskLevel): Int = ContextCompat.getColor(
        context,
        when (effectiveLevel(level)) {
            RiskLevel.NORMAL -> R.color.risk_normal
            RiskLevel.GUARDED -> R.color.risk_guarded
            RiskLevel.STATUS -> R.color.risk_status
            RiskLevel.CAPABILITY -> R.color.risk_capability
            RiskLevel.UNKNOWN -> R.color.risk_unknown
            RiskLevel.NOTICE -> R.color.risk_notice
            RiskLevel.POTENTIAL -> R.color.risk_potential
            RiskLevel.HIGH -> R.color.risk_high
            RiskLevel.EVENT -> R.color.risk_event
        }
    )

    @ColorInt
    fun containerColor(context: Context, level: RiskLevel): Int = ContextCompat.getColor(
        context,
        when (effectiveLevel(level)) {
            RiskLevel.NORMAL -> R.color.risk_normal_container
            RiskLevel.GUARDED -> R.color.risk_guarded_container
            RiskLevel.STATUS -> R.color.risk_status_container
            RiskLevel.CAPABILITY -> R.color.risk_capability_container
            RiskLevel.UNKNOWN -> R.color.risk_unknown_container
            RiskLevel.NOTICE -> R.color.risk_notice_container
            RiskLevel.POTENTIAL -> R.color.risk_potential_container
            RiskLevel.HIGH -> R.color.risk_high_container
            RiskLevel.EVENT -> R.color.risk_event_container
        }
    )

    @ColorInt
    fun onContainerColor(context: Context, level: RiskLevel): Int = ContextCompat.getColor(
        context,
        when (effectiveLevel(level)) {
            RiskLevel.NORMAL -> R.color.risk_normal_on_container
            RiskLevel.GUARDED -> R.color.risk_guarded_on_container
            RiskLevel.STATUS -> R.color.risk_status_on_container
            RiskLevel.CAPABILITY -> R.color.risk_capability_on_container
            RiskLevel.UNKNOWN -> R.color.risk_unknown_on_container
            RiskLevel.NOTICE -> R.color.risk_notice_on_container
            RiskLevel.POTENTIAL -> R.color.risk_potential_on_container
            RiskLevel.HIGH -> R.color.risk_high_on_container
            RiskLevel.EVENT -> R.color.risk_event_on_container
        }
    )

    @ColorInt
    fun onAccentColor(context: Context): Int = ContextCompat.getColor(context, R.color.risk_on_accent)

    @ColorInt
    fun onAccentVariantColor(context: Context): Int = ContextCompat.getColor(context, R.color.risk_on_accent_variant)

    fun style(context: Context, level: RiskLevel): LevelStyle = LevelStyle(
        accent = accentColor(context, level),
        container = containerColor(context, level),
        onContainer = onContainerColor(context, level),
        onAccent = onAccentColor(context),
        icon = iconRes(level),
        label = level.label
    )
}
