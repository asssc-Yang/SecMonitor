package com.dsh.secmonitor.monitor

import android.view.Window
import android.view.WindowManager

/**
 * 截图防护：通过 WindowManager.LayoutParams.FLAG_SECURE 让系统把本窗口标记为"安全窗口"。
 *
 * 能力边界（必须在界面上如实说明）：
 * - 可以阻止：系统截图、录屏（内容为空白）、最近任务列表中的预览；
 * - 不能阻止：外部相机拍摄屏幕；
 * - 不能保证阻止所有截图途径（例如已获取高权限的设备、部分定制系统），
 *   也不能保证拦住每一种截屏工具。
 */
object ScreenshotGuard {

    fun apply(window: Window, enabled: Boolean) {
        if (enabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    fun isSecure(window: Window): Boolean =
        window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
}
