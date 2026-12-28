package com.dsh.secmonitor.ui

import android.content.Context
import android.view.LayoutInflater
import com.dsh.secmonitor.R
import com.dsh.secmonitor.core.SecurityEvent
import com.dsh.secmonitor.core.TimeFormat
import com.dsh.secmonitor.databinding.DialogEventDetailBinding
import com.google.android.material.dialog.MaterialAlertDialogBuilder

/** 事件详情弹窗：展示一条记录的全部字段。 */
object EventDetailDialog {

    fun show(context: Context, event: SecurityEvent) {
        val binding = DialogEventDetailBinding.inflate(LayoutInflater.from(context))
        UiKit.addMetaRow(binding.detailContainer, "发生时间", TimeFormat.full(event.timestamp))
        UiKit.addMetaRow(binding.detailContainer, "事件类别", event.category.displayName)
        UiKit.addMetaRow(binding.detailContainer, "风险等级", event.level.label)
        UiKit.addMetaRow(binding.detailContainer, "检测结果", event.result)
        UiKit.addMetaRow(binding.detailContainer, "是否采取拦截措施", if (event.blocked) "是（该次操作已被拦截）" else "否")
        UiKit.addMetaRow(binding.detailContainer, "检测范围", event.category.scope.label)
        UiKit.addMetaRow(binding.detailContainer, "触发来源", event.source)
        UiKit.addMetaRow(binding.detailContainer, "用户确认", if (event.acknowledged) "已确认并归档" else "未确认")
        UiKit.addMetaRow(binding.detailContainer, "事件说明", event.description)

        MaterialAlertDialogBuilder(context)
            .setTitle(event.category.displayName)
            .setView(binding.root)
            .setPositiveButton(R.string.action_close, null)
            .show()
    }
}
