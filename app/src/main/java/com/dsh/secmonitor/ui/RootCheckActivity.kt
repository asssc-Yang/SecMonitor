package com.dsh.secmonitor.ui

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.dsh.secmonitor.R
import com.dsh.secmonitor.core.EnhancedPermissions
import com.dsh.secmonitor.core.EnvCheckStatus
import com.dsh.secmonitor.core.EnvCheckStrength
import com.dsh.secmonitor.core.RiskConfig
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.RootCheckGroup
import com.dsh.secmonitor.core.RootCheckResult
import com.dsh.secmonitor.core.RootCheckStatus
import com.dsh.secmonitor.core.RootCheckStrength
import com.dsh.secmonitor.core.TimeFormat
import com.dsh.secmonitor.databinding.ActivityRootCheckBinding
import com.dsh.secmonitor.state.MonitorRepository
import kotlinx.coroutines.launch

/**
 * Root / 系统完整性与虚拟化环境深度检测页面。
 *
 * - 默认处于「标准模式」：不申请任何运行时权限、不触发主动 su 弹窗；
 * - 用户可主动开启「增强检测模式」，按需授予所需权限以启用更深层的硬件/基带/基站/Wi-Fi/蓝牙/传感器动态检测，
 *   并可单独选择是否允许主动 su 提权探测。
 */
class RootCheckActivity : BaseMonitoredActivity() {

    private lateinit var binding: ActivityRootCheckBinding

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { _ ->
        renderEnhancedPanel()
        MonitorRepository.refreshRootState()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityRootCheckBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.toolbar.setNavigationOnClickListener { finish() }
        binding.btnRecheck.setOnClickListener { MonitorRepository.refreshRootState() }

        binding.switchEnhancedMode.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked != MonitorRepository.state.value.enhancedMode) {
                MonitorRepository.setEnhancedMode(isChecked)
            }
        }
        binding.switchActiveSuProbe.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked != MonitorRepository.state.value.allowActiveSuProbe) {
                MonitorRepository.setAllowActiveSuProbe(isChecked)
            }
        }
        binding.btnRequestPermissions.setOnClickListener { requestMissingEnhancedPermissions() }
        binding.btnOpenAppSettings.setOnClickListener { openAppPermissionSettings() }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { MonitorRepository.state.collect { render() } }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // 进入页面（或从系统权限设置返回）即重新刷新一次状态
        renderEnhancedPanel()
        MonitorRepository.refreshRootState()
    }

    // ---------------------------------------------------------------------

    private fun render() {
        if (!::binding.isInitialized) return
        val state = MonitorRepository.state.value
        val root = state.root
        UiKit.applyLevelCard(binding.rootCard, root.level)
        val onContainer = RiskConfig.onContainerColor(this, root.level)
        binding.rootTitle.text = root.title
        binding.rootTitle.setTextColor(onContainer)
        binding.rootBody.setTextColor(onContainer)
        binding.rootBody.text = if (root.checking && root.results.isEmpty()) {
            getString(R.string.root_checking)
        } else {
            root.detail
        }

        val modeText = if (root.enhancedMode) "增强模式" else "标准模式（零运行时权限）"
        val stats = StringBuilder()
        stats.append("模式：").append(modeText)
            .append(" · 强证据命中 ").append(root.strongHits).append(" 项")
            .append(" · 中等 ").append(root.mediumHits).append(" 项")
            .append(" · 弱 ").append(root.weakHits).append(" 项")
            .append(" · 无法检查 ").append(root.unavailable).append(" 项")
            .append(" · 共执行 ").append(root.checkedCount).append(" 项")
        if (root.lastCheckAt > 0L) {
            stats.append(" · 检测时间 ").append(TimeFormat.full(root.lastCheckAt))
        }
        if (root.checking) {
            stats.append(" · 正在重新检测…")
        }
        binding.rootStats.text = stats.toString()
        binding.rootStats.setTextColor(onContainer)
        binding.btnRecheck.isEnabled = !root.checking

        renderEnhancedPanel()
        renderGroup(binding.checkList, root.results.filter { it.group == RootCheckGroup.ROOT })
        renderGroup(binding.runtimeList, root.results.filter { it.group == RootCheckGroup.RUNTIME })
        renderEnvironment()
        renderDeviceInfo()
    }

    private fun renderEnhancedPanel() {
        if (!::binding.isInitialized) return
        val state = MonitorRepository.state.value
        if (binding.switchEnhancedMode.isChecked != state.enhancedMode) {
            binding.switchEnhancedMode.isChecked = state.enhancedMode
        }
        if (binding.switchActiveSuProbe.isChecked != state.allowActiveSuProbe) {
            binding.switchActiveSuProbe.isChecked = state.allowActiveSuProbe
        }

        binding.enhancedPanel.visibility = if (state.enhancedMode) View.VISIBLE else View.GONE
        if (!state.enhancedMode) return

        binding.enhancedPermList.removeAllViews()
        val applicable = EnhancedPermissions.applicableRequirements(Build.VERSION.SDK_INT)
        val grantedSet = HashSet<String>()
        applicable.forEach { req ->
            val granted = isGranted(req.permission)
            if (granted) grantedSet += req.permission
            val row = UiKit.addStatusRow(binding.enhancedPermList, req.label)
            UiKit.renderStatusRow(
                row,
                req.purpose,
                if (granted) RiskLevel.NORMAL else RiskLevel.UNKNOWN,
                if (granted) "已授予" else "未授予"
            )
        }
        if (isGranted(EnhancedPermissions.ACCESS_COARSE_LOCATION)) {
            grantedSet += EnhancedPermissions.ACCESS_COARSE_LOCATION
        }
        val missing = EnhancedPermissions.missingRuntimePermissions(Build.VERSION.SDK_INT, grantedSet)
        if (missing.isEmpty()) {
            binding.btnRequestPermissions.isEnabled = false
            binding.btnRequestPermissions.text = getString(R.string.enhanced_all_granted)
        } else {
            binding.btnRequestPermissions.isEnabled = true
            binding.btnRequestPermissions.text = getString(R.string.enhanced_request_permissions)
        }
    }

    private fun requestMissingEnhancedPermissions() {
        val granted = HashSet<String>()
        listOf(
            EnhancedPermissions.READ_PHONE_STATE,
            EnhancedPermissions.ACCESS_FINE_LOCATION,
            EnhancedPermissions.ACCESS_COARSE_LOCATION,
            EnhancedPermissions.BLUETOOTH_CONNECT
        ).forEach { perm ->
            if (isGranted(perm)) granted += perm
        }
        val missing = EnhancedPermissions.missingRuntimePermissions(Build.VERSION.SDK_INT, granted)
        if (missing.isNotEmpty()) {
            permissionLauncher.launch(missing.toTypedArray())
        }
    }

    private fun openAppPermissionSettings() {
        try {
            val intent = Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", packageName, null)
            )
            startActivity(intent)
        } catch (_: Throwable) {
        }
    }

    private fun isGranted(permission: String): Boolean =
        ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED

    private fun renderGroup(container: android.widget.LinearLayout, results: List<RootCheckResult>) {
        container.removeAllViews()
        if (results.isEmpty()) {
            val row = UiKit.addStatusRow(container, "检查项")
            UiKit.renderStatusRow(row, "尚未执行检查", RiskLevel.UNKNOWN)
            return
        }
        // 命中的检查项置顶展示，便于用户第一时间定位问题，其次按原顺序展示
        val ordered = results.sortedWith(
            compareBy<RootCheckResult> {
                when (it.status) {
                    RootCheckStatus.HIT -> 0
                    RootCheckStatus.UNAVAILABLE -> 1
                    RootCheckStatus.CLEAR -> 2
                }
            }
        )
        ordered.forEach { result ->
            val row = UiKit.addStatusRow(container, result.title)
            val pill = buildString {
                if (result.enhancedOnly) append("增强 · ")
                append(result.status.label).append(" · ").append(result.strength.label)
            }
            UiKit.renderStatusRow(
                row,
                result.evidence + "\n实现：" + result.implementation,
                levelOf(result),
                pill
            )
        }
    }

    private fun renderEnvironment() {
        val env = MonitorRepository.state.value.environment
        UiKit.applyLevelCard(binding.envCard, env.level)
        val onContainer = RiskConfig.onContainerColor(this, env.level)
        binding.envTitle.text = env.title
        binding.envTitle.setTextColor(onContainer)
        binding.envBody.setTextColor(onContainer)
        binding.envBody.text = if (env.lastCheckAt == 0L) {
            "尚未执行虚拟化环境检测，点击上方「重新检测」即可。"
        } else {
            env.detail
        }
        val modeText = if (env.enhancedMode) "增强模式" else "标准模式"
        val stats = StringBuilder()
        stats.append("模式：").append(modeText)
            .append(" · 强证据 ").append(env.strongHits).append(" 项")
            .append(" · 中等 ").append(env.mediumHits).append(" 项")
            .append(" · 弱 ").append(env.weakHits).append(" 项")
            .append(" · 无法检查 ").append(env.unavailable).append(" 项")
            .append(" · 共执行 ").append(env.checkedCount).append(" 项")
        if (env.lastCheckAt > 0L) {
            stats.append(" · 检测时间 ").append(TimeFormat.time(env.lastCheckAt))
        }
        binding.envStats.text = stats.toString()
        binding.envStats.setTextColor(onContainer)

        binding.envList.removeAllViews()
        if (env.results.isEmpty()) {
            val row = UiKit.addStatusRow(binding.envList, "检查项")
            UiKit.renderStatusRow(row, "尚未执行检查", RiskLevel.UNKNOWN)
            return
        }
        val ordered = env.results.sortedWith(
            compareBy {
                when (it.status) {
                    EnvCheckStatus.HIT -> 0
                    EnvCheckStatus.UNAVAILABLE -> 1
                    EnvCheckStatus.CLEAR -> 2
                }
            }
        )
        ordered.forEach { result ->
            val row = UiKit.addStatusRow(binding.envList, result.title)
            val level = when {
                result.status == EnvCheckStatus.UNAVAILABLE -> RiskLevel.UNKNOWN
                result.status == EnvCheckStatus.CLEAR -> RiskLevel.STATUS
                result.strength == EnvCheckStrength.STRONG -> RiskLevel.POTENTIAL
                result.strength == EnvCheckStrength.MEDIUM -> RiskLevel.NOTICE
                else -> RiskLevel.STATUS
            }
            val pill = buildString {
                if (result.enhancedOnly) append("增强 · ")
                append(result.status.label).append(" · ").append(result.strength.label)
            }
            UiKit.renderStatusRow(
                row,
                result.evidence + "\n实现：" + result.implementation,
                level,
                pill
            )
        }
    }

    private fun levelOf(result: RootCheckResult): RiskLevel {
        if (result.status == RootCheckStatus.UNAVAILABLE) return RiskLevel.UNKNOWN
        if (result.status == RootCheckStatus.CLEAR) return RiskLevel.STATUS
        return when (result.strength) {
            RootCheckStrength.STRONG -> RiskLevel.HIGH
            RootCheckStrength.MEDIUM -> RiskLevel.POTENTIAL
            RootCheckStrength.WEAK -> RiskLevel.NOTICE
            RootCheckStrength.INFO -> RiskLevel.GUARDED
        }
    }

    private fun renderDeviceInfo() {
        binding.deviceList.removeAllViews()
        addDeviceRow("设备", Build.MANUFACTURER + " " + Build.MODEL)
        addDeviceRow("Android 版本", Build.VERSION.RELEASE + "（API " + Build.VERSION.SDK_INT + "）")
        addDeviceRow("硬件 / 主板 / Bootloader", "${Build.HARDWARE} / ${Build.BOARD} / ${Build.BOOTLOADER}")
        addDeviceRow("支持 ABI", Build.SUPPORTED_ABIS?.joinToString(", ") ?: "未知")
        addDeviceRow("基带版本", runCatching { Build.getRadioVersion() }.getOrNull().orEmpty().ifEmpty { "空" })
        addDeviceRow("构建指纹", Build.FINGERPRINT)
        addDeviceRow(
            "构建标签 Build.TAGS",
            (Build.TAGS ?: "（系统未提供）") +
                if (Build.TAGS?.contains("test-keys") == true) " ← 含 test-keys（测试签名）" else ""
        )
        addDeviceRow(
            "构建类型 Build.TYPE",
            Build.TYPE + if (Build.TYPE == "userdebug" || Build.TYPE == "eng") " ← 非 user 构建，通常表示可调试系统" else ""
        )
        addDeviceRow("本应用是否为可调试构建", if (isOurAppDebuggable()) "是" else "否")

        val behavior = MonitorRepository.state.value.deviceBehavior
        val now = System.currentTimeMillis()
        addDeviceRow(
            "无障碍服务",
            if (!behavior.accessibility.readable) {
                "无法读取"
            } else if (behavior.accessibility.enabledCount == 0) {
                "未启用任何无障碍服务"
            } else {
                behavior.accessibility.serviceLabels.joinToString("；") + " · " + behavior.accessibility.note
            }
        )
        addDeviceRow("窗口模式", com.dsh.secmonitor.core.DeviceBehaviorClassifier.assessWindow(behavior.windowMode).title)
        addDeviceRow(
            "会话离屏",
            com.dsh.secmonitor.core.DeviceBehaviorClassifier.assessSession(behavior.session, now).title +
                " · 累计 " + (behavior.session.effectiveAwayMs(now) / 1000L) + " 秒"
        )
    }

    private fun addDeviceRow(label: String, value: String) {
        val row = UiKit.addStatusRow(binding.deviceList, label)
        UiKit.renderStatusRow(row, value, RiskLevel.STATUS)
    }

    private fun isOurAppDebuggable(): Boolean = try {
        val info = packageManager.getApplicationInfo(packageName, 0)
        info.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
    } catch (_: Throwable) {
        false
    }
}
