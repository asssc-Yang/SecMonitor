package com.dsh.secmonitor.monitor

import android.content.Context
import android.hardware.display.DisplayManager
import android.os.Handler
import android.os.Looper
import android.view.Display

/**
 * 投屏 / 外接显示检测（屏幕共享的第一类线索）。
 *
 * 使用公开 API：DisplayManager.getDisplays() + registerDisplayListener，无需任何权限。
 *
 * 能力边界：
 * - 只能看到系统向普通应用公开的显示设备。无线投屏（Miracast）与外接显示（HDMI/DP）通常会新增一个显示设备，
 *   但在部分设备/系统上投屏使用私有虚拟显示，本应用看不到，因此「没有额外显示设备」不等于「没有被投屏」；
 * - 部分系统自带常驻虚拟显示（名称各异），也会被本检测看到，因此这里只给黄色「需要注意」，
 *   并且把实际看到的设备信息原样列出，交由用户判断，不直接判定为风险。
 */
class ScreenShareMonitor(private val context: Context) {

    private var listener: DisplayManager.DisplayListener? = null

    fun snapshot(): DisplayShareInfo {
        val manager = displayManager()
            ?: return DisplayShareInfo(
                displayCount = 0,
                descriptions = emptyList(),
                extraDisplays = emptyList(),
                scanOk = false,
                note = "系统未提供 DisplayManager，无法检测显示设备。"
            )
        val displays = try {
            manager.displays ?: emptyArray()
        } catch (t: Throwable) {
            emptyArray()
        }
        val valid = displays.filter { it != null && it.isValid }
        val descriptions = valid.map { describe(it) }
        val extras = valid.filter { it.displayId != Display.DEFAULT_DISPLAY }.map { describe(it) }
        return DisplayShareInfo(
            displayCount = valid.size,
            descriptions = descriptions,
            extraDisplays = extras,
            scanOk = true,
            note = if (extras.isEmpty()) {
                "当前只看到默认显示设备。"
            } else {
                "当前看到 " + valid.size + " 个显示设备（默认显示之外的设备见下方列表）。"
            }
        )
    }

    fun register(onChanged: (DisplayShareInfo) -> Unit) {
        if (listener != null) return
        val manager = displayManager() ?: return
        val created = object : DisplayManager.DisplayListener {
            override fun onDisplayAdded(displayId: Int) {
                onChanged(snapshot())
            }

            override fun onDisplayRemoved(displayId: Int) {
                onChanged(snapshot())
            }

            override fun onDisplayChanged(displayId: Int) {
                onChanged(snapshot())
            }
        }
        try {
            manager.registerDisplayListener(created, Handler(Looper.getMainLooper()))
            listener = created
        } catch (t: Throwable) {
            listener = null
        }
    }

    fun unregister() {
        val created = listener ?: return
        try {
            displayManager()?.unregisterDisplayListener(created)
        } catch (t: Throwable) {
            // 忽略
        }
        listener = null
    }

    private fun describe(display: Display): String =
        (if (display.displayId == Display.DEFAULT_DISPLAY) "默认显示 " else "额外显示 ") +
            "#" + display.displayId + " " + (display.name ?: "未命名") +
            "（状态 " + stateLabel(display.state) + " · flags=0x" + Integer.toHexString(display.flags) + "）"

    private fun stateLabel(state: Int): String = when (state) {
        Display.STATE_ON -> "已开启"
        Display.STATE_OFF -> "已关闭"
        Display.STATE_DOZE -> "低功耗"
        Display.STATE_DOZE_SUSPEND -> "低功耗挂起"
        Display.STATE_VR -> "VR"
        Display.STATE_ON_SUSPEND -> "开启但挂起"
        else -> "未知(" + state + ")"
    }

    private fun displayManager(): DisplayManager? =
        context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
}

/** 显示设备扫描结果。 */
data class DisplayShareInfo(
    val displayCount: Int,
    val descriptions: List<String>,
    val extraDisplays: List<String>,
    val scanOk: Boolean,
    val note: String
)
