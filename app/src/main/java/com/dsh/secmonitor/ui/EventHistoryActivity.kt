package com.dsh.secmonitor.ui

import android.os.Bundle
import android.view.View
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.dsh.secmonitor.R
import com.dsh.secmonitor.databinding.ActivityEventHistoryBinding
import com.dsh.secmonitor.state.MonitorRepository
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.launch

/** 风险事件记录页：查看详情、清空历史。 */
class EventHistoryActivity : BaseMonitoredActivity() {

    private lateinit var binding: ActivityEventHistoryBinding
    private val adapter = SecurityEventAdapter { event -> EventDetailDialog.show(this, event) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityEventHistoryBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.toolbar.setNavigationOnClickListener { finish() }
        binding.eventList.layoutManager = LinearLayoutManager(this)
        binding.eventList.adapter = adapter
        binding.btnClear.setOnClickListener { confirmClear() }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { MonitorRepository.events.collect { render(it) } }
            }
        }
    }

    private fun render(events: List<com.dsh.secmonitor.core.SecurityEvent>) {
        adapter.submit(events)
        binding.emptyView.visibility = if (events.isEmpty()) View.VISIBLE else View.GONE
        binding.btnClear.isEnabled = events.isNotEmpty()
        binding.historySummary.text = "共 " + events.size + " 条本地记录（最新在最前）。" +
            "记录只保存在本机，清空后不可恢复；「暂时隐藏警告」不会删除任何历史记录。"
    }

    private fun confirmClear() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.history_clear_confirm_title)
            .setMessage(R.string.history_clear_confirm_message)
            .setNegativeButton(R.string.action_cancel, null)
            .setPositiveButton(R.string.action_clear_history) { _, _ ->
                MonitorRepository.clearHistory()
            }
            .show()
    }
}
