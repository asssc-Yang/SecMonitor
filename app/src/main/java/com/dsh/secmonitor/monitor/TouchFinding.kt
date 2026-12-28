package com.dsh.secmonitor.monitor

import android.os.Build
import com.dsh.secmonitor.core.ObscurationStatus

/**
 * 一次触摸事件的遮挡检测结果。
 *
 * 该结果是"事件级"的：它只描述被检测的那一次触摸事件，
 * 不能外推为"当前不存在悬浮窗"的持续监控结论。
 */
data class TouchFinding(
    /** 触发的动作，例如 ACTION_DOWN。 */
    val actionLabel: String,
    /** MotionEvent.getFlags() 的原始值，保留原始数据便于排查。 */
    val flags: Int,
    val status: ObscurationStatus,
    val timestamp: Long,
    val activityName: String,
    val x: Float,
    val y: Float
) {
    /** 检测结果的客观描述（相同输入产生相同文本，便于事件去重）。 */
    fun describe(): String = when (status) {
        ObscurationStatus.FULLY_OBSCURED ->
            actionLabel + " 事件被系统标记为完全遮挡（FLAG_WINDOW_IS_OBSCURED，flags=0x" +
                Integer.toHexString(flags) + "）。"
        ObscurationStatus.PARTIALLY_OBSCURED ->
            actionLabel + " 事件被系统标记为部分遮挡（FLAG_WINDOW_IS_PARTIALLY_OBSCURED，flags=0x" +
                Integer.toHexString(flags) + "）。"
        ObscurationStatus.CLEAR ->
            actionLabel + " 事件未报告遮挡标志（flags=0x" + Integer.toHexString(flags) + "）。"
        ObscurationStatus.UNSUPPORTED ->
            "当前系统（API " + Build.VERSION.SDK_INT + "）无法提供遮挡标志，本次触摸无法判断。"
        ObscurationStatus.NO_EVENT ->
            "尚未采集到可判断的触摸事件。"
    }
}
