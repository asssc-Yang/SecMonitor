package com.dsh.secmonitor.ui

import android.content.Context
import android.graphics.drawable.GradientDrawable
import android.view.LayoutInflater
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.annotation.ColorInt
import androidx.core.content.ContextCompat
import com.dsh.secmonitor.R
import com.dsh.secmonitor.core.RiskConfig
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.databinding.ItemMetaRowBinding
import com.dsh.secmonitor.databinding.ItemStatusRowBinding

/** 界面通用工具：圆角背景、状态行、颜色应用。 */
object UiKit {

    fun dp(context: Context, value: Float): Float = value * context.resources.displayMetrics.density

    /** 生成圆角背景（可选描边），用于按风险等级给卡片上色。 */
    fun roundedBackground(
        @ColorInt fillColor: Int,
        radiusPx: Float,
        @ColorInt strokeColor: Int? = null,
        strokeWidthPx: Int = 0
    ): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = radiusPx
        setColor(fillColor)
        if (strokeColor != null && strokeWidthPx > 0) {
            setStroke(strokeWidthPx, strokeColor)
        }
    }

    /** 给整块卡片应用某个风险等级的配色（容器色 + 同色描边）。 */
    fun applyLevelCard(view: View, level: RiskLevel, radiusDp: Float = 18f, strokeDp: Float = 1.5f) {
        val context = view.context
        view.background = roundedBackground(
            fillColor = RiskConfig.containerColor(context, level),
            radiusPx = dp(context, radiusDp),
            strokeColor = RiskConfig.accentColor(context, level),
            strokeWidthPx = dp(context, strokeDp).toInt()
        )
    }

    /** 给"状态胶囊"应用等级配色。 */
    fun applyPill(view: TextView, level: RiskLevel, text: String) {
        val context = view.context
        view.text = text
        view.setTextColor(RiskConfig.onContainerColor(context, level))
        view.background = roundedBackground(
            fillColor = RiskConfig.containerColor(context, level),
            radiusPx = dp(context, 100f)
        )
    }

    /** 给"实心强调块"应用等级配色（用于顶部大号状态栏）。 */
    fun applySolid(view: View, level: RiskLevel) {
        val context = view.context
        view.background = roundedBackground(
            fillColor = RiskConfig.accentColor(context, level),
            radiusPx = dp(context, 20f)
        )
    }

    fun tintIcon(icon: ImageView, level: RiskLevel, useOnAccent: Boolean) {
        val context = icon.context
        icon.setImageResource(RiskConfig.iconRes(level))
        icon.setColorFilter(
            if (useOnAccent) RiskConfig.onAccentColor(context) else RiskConfig.accentColor(context, level)
        )
    }

    /** 生成一行"检测项"状态行并添加到 [parent]。 */
    fun addStatusRow(parent: LinearLayout, label: String): ItemStatusRowBinding {
        val binding = ItemStatusRowBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        binding.rowLabel.text = label
        parent.addView(binding.root)
        return binding
    }

    fun renderStatusRow(binding: ItemStatusRowBinding, value: String, level: RiskLevel) {
        renderStatusRow(binding, value, level, level.label)
    }

    /** 与上一个方法相同，但可以自定义右侧胶囊里的文字（例如「检测到 · 强证据」）。 */
    fun renderStatusRow(binding: ItemStatusRowBinding, value: String, level: RiskLevel, pillText: String) {
        binding.rowValue.text = value
        val context = binding.root.context
        binding.rowDot.background = roundedBackground(
            fillColor = RiskConfig.accentColor(context, level),
            radiusPx = dp(context, 50f)
        )
        applyPill(binding.rowLevel, level, pillText)
    }

    /** 生成一行"标签 + 值"的详情行。 */
    fun addMetaRow(parent: LinearLayout, label: String, value: String): ItemMetaRowBinding {
        val binding = ItemMetaRowBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        binding.metaLabel.text = label
        binding.metaValue.text = value
        parent.addView(binding.root)
        return binding
    }

    fun color(context: Context, resId: Int): Int = ContextCompat.getColor(context, resId)
}
