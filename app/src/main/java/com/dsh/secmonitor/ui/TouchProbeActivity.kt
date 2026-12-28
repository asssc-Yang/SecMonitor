package com.dsh.secmonitor.ui

import android.os.Bundle
import android.view.MotionEvent
import android.view.View
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.dsh.secmonitor.R
import com.dsh.secmonitor.core.ObscurationStatus
import com.dsh.secmonitor.core.RiskConfig
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.TimeFormat
import com.dsh.secmonitor.databinding.ActivityTouchProbeBinding
import com.dsh.secmonitor.databinding.ItemStatusRowBinding
import com.dsh.secmonitor.monitor.TouchObscurationAnalyzer
import com.dsh.secmonitor.state.MonitorRepository
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.launch

/**
 * 触摸遮挡检测演示页。
 *
 * 关键说明（界面上也会明确写出）：
 * - 遮挡判定只在触摸事件发生时进行，属于"事件级检测结果"，不是持续监控结论；
 * - 系统没有报告遮挡标志 ≠ 当前不存在悬浮窗；
 * - 只有程序确实拦截了操作，界面才会显示"已拦截"。
 */
class TouchProbeActivity : BaseMonitoredActivity() {

    private lateinit var binding: ActivityTouchProbeBinding
    private var resultRow: ItemStatusRowBinding? = null
    private var blockedRow: ItemStatusRowBinding? = null
    private var filterRow: ItemStatusRowBinding? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityTouchProbeBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.toolbar.setNavigationOnClickListener { finish() }
        setupRows()
        setupControls()
        observeState()
    }

    private fun setupRows() {
        resultRow = UiKit.addStatusRow(binding.probeStatusList, "最近一次触摸事件判定")
        blockedRow = UiKit.addStatusRow(binding.probeStatusList, "累计拦截次数")
        filterRow = UiKit.addStatusRow(binding.probeStatusList, "框架级触摸过滤")
    }

    private fun setupControls() {
        binding.switchFilter.isChecked = true
        binding.switchFilter.setOnCheckedChangeListener { _, checked ->
            binding.btnSensitive.setFilteringEnabled(checked)
            binding.probeArea.filterTouchesWhenObscured = checked
            renderAll()
        }
        binding.switchBlock.isChecked = blockFullyObscuredTouches
        binding.switchBlock.setOnCheckedChangeListener { _, checked ->
            blockFullyObscuredTouches = checked
            renderAll()
        }

        binding.probeArea.setOnTouchListener { _, event ->
            if (event.actionMasked == MotionEvent.ACTION_DOWN) {
                binding.probeAreaHint.text = "坐标 (" + event.x.toInt() + ", " + event.y.toInt() +
                    ") · flags=0x" + Integer.toHexString(event.flags)
            }
            false
        }

        // 系统因遮挡过滤掉触摸时会回调到这里（框架级过滤确实生效的客观证据）
        binding.btnSensitive.onObscuredTouchFiltered = {
            MonitorRepository.recordSensitiveActionResult(
                this,
                executed = false,
                detail = "系统框架层（setFilterTouchesWhenObscured）过滤了本次遮挡触摸。"
            )
        }

        binding.btnSensitive.setOnClickListener {
            if (recentlyObscured()) {
                // 防御性二次检查：即使事件到达了点击回调，也不执行敏感操作
                MonitorRepository.recordSensitiveActionResult(
                    this,
                    executed = false,
                    detail = "应用层二次校验发现最近一次触摸被标记为遮挡。"
                )
                showRefused()
            } else {
                MonitorRepository.recordSensitiveActionResult(this, executed = true, detail = "")
                MaterialAlertDialogBuilder(this)
                    .setTitle("敏感操作已执行")
                    .setMessage(
                        "本次触摸未被系统标记为遮挡，操作已执行。\n\n" +
                            "注意：这只说明本次触摸没有触发遮挡标志，不能证明当前不存在任何悬浮窗。"
                    )
                    .setPositiveButton(R.string.action_ok, null)
                    .show()
            }
        }

        binding.btnNormalAction.setOnClickListener {
            MonitorRepository.recordSensitiveActionResult(this, executed = true, detail = "")
            MaterialAlertDialogBuilder(this)
                .setTitle("普通操作已执行")
                .setMessage("普通操作不做遮挡拦截，仅记录警告（需求中「一般页面可选择警告或阻止」）。")
                .setPositiveButton(R.string.action_ok, null)
                .show()
        }

        binding.btnBaseline.setOnClickListener {
            MonitorRepository.recordTouchBaseline(this)
            MaterialAlertDialogBuilder(this)
                .setTitle("已记录触摸基线")
                .setMessage("已在风险事件记录中新增一条触摸基线记录，用于验证触摸事件可以被正常采集。")
                .setPositiveButton(R.string.action_ok, null)
                .show()
        }
    }

    private fun recentlyObscured(): Boolean {
        val touch = MonitorRepository.state.value.touch
        val fresh = System.currentTimeMillis() - touch.timestamp < 1500L
        return fresh && (touch.status == ObscurationStatus.FULLY_OBSCURED ||
            touch.status == ObscurationStatus.PARTIALLY_OBSCURED)
    }

    private fun showRefused() {
        MaterialAlertDialogBuilder(this)
            .setTitle("检测到遮挡风险")
            .setMessage("系统报告当前触摸事件可能受到其他窗口遮挡。为保护敏感操作，本次操作已被拦截。")
            .setPositiveButton(R.string.action_ok, null)
            .show()
    }

    private fun observeState() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { MonitorRepository.state.collect { renderAll() } }
            }
        }
    }

    private fun renderAll() {
        if (!::binding.isInitialized) return
        val state = MonitorRepository.state.value
        val touch = state.touch

        UiKit.applyLevelCard(binding.probeResultCard, touch.status.level)
        val onContainer = RiskConfig.onContainerColor(this, touch.status.level)
        binding.probeResultTitle.text = touch.status.label
        binding.probeResultTitle.setTextColor(onContainer)
        binding.probeResultDetail.setTextColor(onContainer)
        binding.probeResultDetail.text = if (touch.status == ObscurationStatus.NO_EVENT) {
            "本页还没有产生可判断的触摸事件。请在下方区域点击后再查看结果——未发生触摸时，任何「安全」或「风险」的结论都是没有依据的。"
        } else {
            "动作：" + touch.actionLabel + " · flags=0x" + Integer.toHexString(touch.flags) +
                " · 时间：" + TimeFormat.full(touch.timestamp) +
                " · 来源：" + touch.activity +
                "\n\n该结论仅针对这一次触摸事件。系统没有报告遮挡标志，不代表当前不存在悬浮窗。"
        }

        resultRow?.let { row ->
            val value = if (touch.status == ObscurationStatus.NO_EVENT) {
                "暂无可判断的触摸事件"
            } else {
                touch.status.label + " · " + touch.actionLabel + " · flags=0x" + Integer.toHexString(touch.flags)
            }
            UiKit.renderStatusRow(row, value, touch.status.level)
        }
        blockedRow?.let { row ->
            UiKit.renderStatusRow(
                row,
                getString(R.string.blocked_count_format, touch.blockedCount) +
                    "（只有真正拦截了触摸才会计数）",
                if (touch.blockedCount > 0) RiskLevel.HIGH else RiskLevel.NORMAL
            )
        }
        filterRow?.let { row ->
            val filterOn = binding.switchFilter.isChecked
            val partialSupported = TouchObscurationAnalyzer.partialFlagSupported(android.os.Build.VERSION.SDK_INT)
            UiKit.renderStatusRow(
                row,
                (if (filterOn) "已启用 setFilterTouchesWhenObscured(true)" else "未启用框架级过滤") +
                    " · 完全遮挡标志：可读 · 部分遮挡标志：" + (if (partialSupported) "可读（API 29+）" else "不支持（需要 API 29+）"),
                if (filterOn) RiskLevel.GUARDED else RiskLevel.STATUS
            )
        }
    }
}
