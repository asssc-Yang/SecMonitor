package com.dsh.secmonitor.state

import android.content.Context

/**
 * 应用设置（使用应用私有 SharedPreferences 保存）。
 *
 * 注意：增强检测模式与主动 su 探测默认均为 false（默认不申请任何运行时权限）。
 */
class SettingsStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    var screenshotGuardEnabled: Boolean
        get() = prefs.getBoolean(KEY_GUARD, false)
        set(value) = prefs.edit().putBoolean(KEY_GUARD, value).apply()

    var enhancedDetectionEnabled: Boolean
        get() = prefs.getBoolean(KEY_ENHANCED_MODE, false)
        set(value) = prefs.edit().putBoolean(KEY_ENHANCED_MODE, value).apply()

    var allowActiveSuProbe: Boolean
        get() = prefs.getBoolean(KEY_ALLOW_SU_PROBE, false)
        set(value) = prefs.edit().putBoolean(KEY_ALLOW_SU_PROBE, value).apply()

    companion object {
        private const val PREFS_NAME = "secmonitor_settings"
        private const val KEY_GUARD = "screenshot_guard_enabled"
        private const val KEY_ENHANCED_MODE = "enhanced_detection_enabled"
        private const val KEY_ALLOW_SU_PROBE = "allow_active_su_probe"
    }
}
