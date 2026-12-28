package com.dsh.secmonitor.ui

import android.content.Context
import android.util.AttributeSet
import android.view.MotionEvent
import com.google.android.material.button.MaterialButton
import com.google.android.material.R as MaterialR

/**
 * 敏感操作按钮。
 *
 * 采用需求中提到的框架级防护：View.setFilterTouchesWhenObscured(true)。
 * 该标志由系统在分发触摸事件时判断（View.dispatchTouchEvent -> onFilterTouchEventForSecurity），
 * 一旦本次触摸被标记为"窗口被遮挡"，事件不会传递给该控件的点击逻辑。
 *
 * 同时重写 [onFilterTouchEventForSecurity] 以便把"系统过滤掉了一次遮挡触摸"这一事实
 * 上报给监测面板——这是 Android 上少有的、无需特殊权限即可确认遮挡的手段。
 */
class SensitiveActionButton @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = MaterialR.attr.materialButtonStyle
) : MaterialButton(context, attrs, defStyleAttr) {

    /** 系统因遮挡过滤掉一次触摸时回调（在主线程）。 */
    var onObscuredTouchFiltered: (() -> Unit)? = null

    init {
        // 需求：对敏感按钮研究并使用 setFilterTouchesWhenObscured(true)
        filterTouchesWhenObscured = true
    }

    override fun onFilterTouchEventForSecurity(event: MotionEvent): Boolean {
        val allowed = super.onFilterTouchEventForSecurity(event)
        if (!allowed) {
            onObscuredTouchFiltered?.invoke()
        }
        return allowed
    }

    fun setFilteringEnabled(enabled: Boolean) {
        filterTouchesWhenObscured = enabled
    }
}
