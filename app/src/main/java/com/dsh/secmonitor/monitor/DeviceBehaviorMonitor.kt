package com.dsh.secmonitor.monitor

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import com.dsh.secmonitor.core.AccessibilitySnapshot

/**
 * 读取「已启用的无障碍服务」列表。
 *
 * 这是本案例研究中最值得抄的一项：**零权限、公开 API**，
 * 却能直接反映"屏幕上有没有读屏/自动化工具在活动"。
 *
 * 能力边界：
 * - 只能看到「哪些无障碍服务已启用」，看不到它们在做什么；
 * - Android 13+ 起，系统限制普通应用查询「是否正在运行」，只能拿到启用列表；
 * - 因此「列表为空」不等于"系统里没有任何可辅助自动化的手段"。
 */
class DeviceBehaviorMonitor(private val context: Context) {

    /** 第二来源：读取 Settings.Secure 的 enabled_accessibility_services（普通应用可读）。 */
    private fun readEnabledServicesFromSettings(): List<String>? = try {
        val raw = Settings.Secure.getString(context.contentResolver, "enabled_accessibility_services")
        if (raw == null) emptyList() else raw.split(':').filter { it.isNotBlank() }
    } catch (t: Throwable) {
        null
    }

    fun readAccessibility(): AccessibilitySnapshot {
        val manager = try {
            context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
        } catch (t: Throwable) {
            null
        } ?: return AccessibilitySnapshot(readable = false, note = "系统未提供 AccessibilityManager")

        val services = try {
            manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
        } catch (t: Throwable) {
            null
        } ?: return AccessibilitySnapshot(readable = false, note = "查询无障碍服务列表时抛出异常")

        val labels = ArrayList<String>(services.size)
        services.forEach { info ->
            val label = try {
                info.resolveInfo?.serviceInfo?.loadLabel(context.packageManager)?.toString()
            } catch (t: Throwable) {
                null
            }
            val pkg = try {
                info.resolveInfo?.serviceInfo?.packageName
            } catch (t: Throwable) {
                null
            } ?: "未知包名"
            if (!label.isNullOrBlank() && label != pkg) {
                labels += label + "（" + pkg + "）"
            } else {
                labels += pkg
            }
        }

        // 交叉核验：Settings.Secure 里的启用列表（第二来源，无需权限）
        val fromSettings = readEnabledServicesFromSettings()
        val crossCheck = when {
            fromSettings == null -> "（Settings 侧不可读，未做交叉核验）"
            fromSettings.isEmpty() && labels.isEmpty() -> "（交叉核验一致：两边都为空）"
            fromSettings.size == labels.size -> "（交叉核验一致：Settings 侧 " + fromSettings.size + " 项）"
            else -> "（交叉核验不一致：Settings 侧 " + fromSettings.size + " 项，AccessibilityManager 侧 " +
                labels.size + " 项，以系统实际运行状态为准）"
        }

        return AccessibilitySnapshot(
            enabledCount = labels.size,
            serviceLabels = labels.distinct(),
            readable = true,
            note = (if (labels.isEmpty()) "未启用任何无障碍服务" else "已启用 " + labels.size + " 个") + crossCheck
        )
    }
}
