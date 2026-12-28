package com.dsh.secmonitor.ui

import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import androidx.core.content.ContextCompat
import com.dsh.secmonitor.R
import com.dsh.secmonitor.core.CapabilityDetector
import com.dsh.secmonitor.core.CapabilityInfo
import com.dsh.secmonitor.core.EnhancedPermissions
import com.dsh.secmonitor.core.RiskConfig
import com.dsh.secmonitor.databinding.ActivityCapabilitiesBinding
import com.dsh.secmonitor.databinding.ItemCapabilityBinding
import com.dsh.secmonitor.state.MonitorRepository

/** 检测能力与权限说明页。 */
class CapabilitiesActivity : BaseMonitoredActivity() {

    private lateinit var binding: ActivityCapabilitiesBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityCapabilitiesBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.toolbar.setNavigationOnClickListener { finish() }
        renderSystemInfo()
        renderCapabilities(CapabilityDetector.detect(Build.VERSION.SDK_INT))
        renderPermissionNote()
    }

    private fun renderSystemInfo() {
        UiKit.addMetaRow(binding.systemInfoList, "应用版本", appVersion())
        UiKit.addMetaRow(binding.systemInfoList, "Android 版本", Build.VERSION.RELEASE + "（API " + Build.VERSION.SDK_INT + "）")
        UiKit.addMetaRow(binding.systemInfoList, "设备型号", Build.MANUFACTURER + " " + Build.MODEL)
        UiKit.addMetaRow(binding.systemInfoList, "targetSdkVersion", "34（Android 14）")
        UiKit.addMetaRow(binding.systemInfoList, "minSdkVersion", "24（Android 7.0）")
        UiKit.addMetaRow(
            binding.systemInfoList,
            "DETECT_SCREEN_CAPTURE 权限",
            if (checkSelfPermission("android.permission.DETECT_SCREEN_CAPTURE") == PackageManager.PERMISSION_GRANTED) {
                "已授予（install-time 权限，无需运行时申请）"
            } else {
                "未授予或当前系统不支持"
            }
        )
        UiKit.addMetaRow(binding.systemInfoList, "网络权限", "未申请（应用不发起任何网络请求）")
        UiKit.addMetaRow(binding.systemInfoList, "SYSTEM_ALERT_WINDOW / USAGE_STATS / 无障碍 / 存储", "未申请")
        val enhancedOn = MonitorRepository.state.value.enhancedMode
        UiKit.addMetaRow(
            binding.systemInfoList,
            "增强检测模式",
            if (enhancedOn) "已开启（可在设备完整性页关闭）" else "未开启（默认标准模式，不申请任何运行时权限）"
        )
        EnhancedPermissions.applicableRequirements(Build.VERSION.SDK_INT).forEach { req ->
            val granted = ContextCompat.checkSelfPermission(this, req.permission) == PackageManager.PERMISSION_GRANTED
            UiKit.addMetaRow(
                binding.systemInfoList,
                req.label,
                if (granted) "已授予（用于增强检测模式）" else "未授予（默认不申请）"
            )
        }
    }

    private fun renderCapabilities(capabilities: List<CapabilityInfo>) {
        binding.capabilityList.removeAllViews()
        capabilities.forEach { capability ->
            val item = ItemCapabilityBinding.inflate(LayoutInflater.from(this), binding.capabilityList, false)
            item.capTitle.text = capability.title
            UiKit.applyPill(item.capStatus, capability.status.level, capability.status.label)
            item.capApi.text = "API：" + capability.apiNote
            item.capDesc.text = capability.description
            UiKit.applyLevelCard(item.root, capability.status.level, radiusDp = 14f, strokeDp = 1f)
            binding.capabilityList.addView(item.root)
        }
    }

    private fun renderPermissionNote() {
        val note = StringBuilder()
        note.append("默认模式（不申请任何运行时权限）：\n")
        note.append("• android.permission.DETECT_SCREEN_CAPTURE（Android 14 / API 34 及以上用于接收系统截图事件回调，install-time 权限）\n\n")
        note.append("可选「增强检测模式」运行时权限（默认全部未授予，仅用户手动开启并点击授权时才会请求）：\n")
        note.append("• READ_PHONE_STATE：检测模拟器默认号码、语音信箱、SIM 状态及调制解调器特征（不保存任何号码）\n")
        note.append("• ACCESS_FINE_LOCATION / ACCESS_COARSE_LOCATION：检测蜂窝基站、虚拟 Wi-Fi SSID 及模拟定位特征\n")
        note.append("• BLUETOOTH_CONNECT（Android 12+）：检查实体蓝牙硬件适配器是否存在及其名称\n")
        note.append("• ACCESS_WIFI_STATE：仅在增强模式开启且授予位置权限后读取当前 Wi-Fi SSID\n\n")
        note.append("明确未申请：SYSTEM_ALERT_WINDOW、PACKAGE_USAGE_STATS、QUERY_ALL_PACKAGES、无障碍服务、存储、相机、录音与网络权限。\n\n")
        note.append("因此以下能力在本应用中始终保持「受限」并以灰色如实标注：\n")
        note.append("• 无法枚举其他应用的悬浮窗，也无法确认某个遮挡是否来自具体应用；\n")
        note.append("• 无法检测其他应用是否正在录屏（Android 15+ 系统回调除外）；\n")
        note.append("• 触摸遮挡标志只在触摸事件发生时出现，未发生触摸时无法给出结论。")
        binding.permissionNote.text = note.toString()
        binding.permissionNote.setTextColor(RiskConfig.onContainerColor(this, com.dsh.secmonitor.core.RiskLevel.UNKNOWN))
        UiKit.applyLevelCard(binding.permissionNote, com.dsh.secmonitor.core.RiskLevel.UNKNOWN, radiusDp = 18f, strokeDp = 1f)
    }

    private fun appVersion(): String = try {
        packageManager.getPackageInfo(packageName, 0).versionName ?: "1.0.0"
    } catch (t: Throwable) {
        "1.0.0"
    }
}
