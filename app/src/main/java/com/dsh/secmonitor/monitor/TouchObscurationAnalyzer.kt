package com.dsh.secmonitor.monitor

import android.view.MotionEvent
import com.dsh.secmonitor.core.ObscurationStatus

/**
 * 触摸遮挡分析器。
 *
 * 只使用 Android 公开 API：
 * - [MotionEvent.getFlags]（API 9+）读取系统附带的遮挡标志；
 * - FLAG_WINDOW_IS_OBSCURED（API 1+，完全遮挡）；
 * - FLAG_WINDOW_IS_PARTIALLY_OBSCURED（API 29+，部分遮挡）。
 *
 * 说明：
 * 1. 遮挡标志只在触摸事件上附带，因此"没有触摸"时无法给出任何结论；
 * 2. 遮挡标志只能说明"这次触摸可能被其他窗口遮挡"，无法指出是哪个应用；
 * 3. Android 12（API 31）及以上系统默认拦截来自不可信覆盖层的点击，
 *    因此完全遮挡标志出现的频率会明显下降，不能据此认为设备上不存在悬浮窗。
 */
object TouchObscurationAnalyzer {

    /** 与 MotionEvent.FLAG_WINDOW_IS_OBSCURED 保持一致（常量值已用 javap 核对 = 1）。 */
    const val FLAG_WINDOW_IS_OBSCURED = 0x00000001

    /** 与 MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED 保持一致（API 29 引入，值 = 2）。 */
    const val FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x00000002

    const val ACTION_DOWN_ID = 0
    const val ACTION_POINTER_DOWN_ID = 5

    /** 部分遮挡标志需要 Android 10（API 29）及以上。 */
    fun partialFlagSupported(sdkInt: Int): Boolean = sdkInt >= 29

    /**
     * 纯函数：判定某次触摸事件的状态。
     *
     * @return null 表示该动作不参与判定（例如 MOVE/UP，避免同一次手势产生大量重复判定）。
     */
    fun classify(actionMasked: Int, flags: Int, sdkInt: Int): ObscurationStatus? {
        if (actionMasked != ACTION_DOWN_ID && actionMasked != ACTION_POINTER_DOWN_ID) return null
        if (flags and FLAG_WINDOW_IS_OBSCURED != 0) return ObscurationStatus.FULLY_OBSCURED
        if (partialFlagSupported(sdkInt) && flags and FLAG_WINDOW_IS_PARTIALLY_OBSCURED != 0) {
            return ObscurationStatus.PARTIALLY_OBSCURED
        }
        return ObscurationStatus.CLEAR
    }

    /** 从真实 MotionEvent 中提取判定结果。 */
    fun inspect(event: MotionEvent, activityName: String, now: Long, sdkInt: Int): TouchFinding? {
        val actionMasked = event.actionMasked
        val flags = event.flags
        val status = classify(actionMasked, flags, sdkInt) ?: return null
        return TouchFinding(
            actionLabel = actionLabel(actionMasked),
            flags = flags,
            status = status,
            timestamp = now,
            activityName = activityName,
            x = event.x,
            y = event.y
        )
    }

    fun actionLabel(actionMasked: Int): String = when (actionMasked) {
        ACTION_DOWN_ID -> "ACTION_DOWN"
        ACTION_POINTER_DOWN_ID -> "ACTION_POINTER_DOWN"
        MotionEvent.ACTION_MOVE -> "ACTION_MOVE"
        MotionEvent.ACTION_UP -> "ACTION_UP"
        MotionEvent.ACTION_CANCEL -> "ACTION_CANCEL"
        else -> "ACTION_" + actionMasked
    }

    /** 是否应该对该结果执行拦截（完全遮挡默认拦截；部分遮挡默认仅警告）。 */
    fun shouldBlock(status: ObscurationStatus, blockFullyObscured: Boolean, blockPartiallyObscured: Boolean): Boolean =
        when (status) {
            ObscurationStatus.FULLY_OBSCURED -> blockFullyObscured
            ObscurationStatus.PARTIALLY_OBSCURED -> blockPartiallyObscured
            else -> false
        }
}
