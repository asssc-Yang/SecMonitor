package com.dsh.secmonitor.ui

import android.os.Bundle
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.dsh.secmonitor.R
import com.dsh.secmonitor.core.RiskConfig
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.databinding.ActivityProtectedContentBinding
import com.dsh.secmonitor.monitor.ScreenshotGuard
import com.dsh.secmonitor.state.MonitorRepository
import kotlinx.coroutines.launch

/**
 * 受保护页面：演示"在指定 Activity 中启用截图防护"。
 *
 * - 跟随全局开关（主页开关）；
 * - 也可以在本页单独强制开启（忽略全局开关），用于验证 FLAG_SECURE 的实际效果；
 * - 屏幕旋转 / 页面切换 / Activity 重建 后都会重新应用标志（见基类 applySecureFlag）。
 */
class ProtectedContentActivity : BaseMonitoredActivity() {

    private lateinit var binding: ActivityProtectedContentBinding
    private var forceSecureHere = false

    override val forceSecureWindow: Boolean
        get() = forceSecureHere

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityProtectedContentBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.toolbar.setNavigationOnClickListener { finish() }

        binding.switchGuardHere.setOnCheckedChangeListener { _, checked ->
            forceSecureHere = checked
            applySecureFlag()
            render()
        }
        binding.switchGuardHere.isChecked = false

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { MonitorRepository.state.collect { render() } }
            }
        }
    }

    private fun render() {
        val state = MonitorRepository.state.value
        val secure = forceSecureHere || state.guardEnabled
        val level = if (secure) RiskLevel.GUARDED else RiskLevel.STATUS

        UiKit.applyLevelCard(binding.protectedStateCard, level)
        val onContainer = RiskConfig.onContainerColor(this, level)
        binding.protectedStateTitle.setTextColor(onContainer)
        binding.protectedStateBody.setTextColor(onContainer)
        binding.protectedStateTitle.text = if (secure) {
            "截图防护已开启"
        } else {
            "截图防护未开启"
        }
        binding.protectedStateBody.text = buildString {
            if (secure) {
                append("当前窗口已应用 FLAG_SECURE，系统截图与录屏通常会被阻止或产生空白画面。")
            } else {
                append("当前窗口未应用 FLAG_SECURE，系统截图与录屏可以正常获取本页内容。")
            }
            append("\n\n实际标志位：")
            append(if (ScreenshotGuard.isSecure(window)) "FLAG_SECURE = 已设置" else "FLAG_SECURE = 未设置")
            append(" · 全局开关：")
            append(if (state.guardEnabled) "已开启" else "未开启")
            append(" · 本页强制防护：")
            append(if (forceSecureHere) "已开启" else "未开启")
            append("\n\nFLAG_SECURE 不能阻止外部相机拍摄屏幕，也不能保证阻止所有截图途径。")
        }

        if (binding.switchGuardHere.isChecked != forceSecureHere) {
            binding.switchGuardHere.isChecked = forceSecureHere
        }
    }
}
