package com.dsh.secmonitor.ui

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import com.dsh.secmonitor.core.SecurityEvent
import com.dsh.secmonitor.core.TimeFormat
import com.dsh.secmonitor.databinding.ItemEventBinding

/** 风险事件记录列表适配器（最新的记录排在最前）。 */
class SecurityEventAdapter(
    private val onClick: (SecurityEvent) -> Unit
) : RecyclerView.Adapter<SecurityEventAdapter.EventHolder>() {

    private val items = ArrayList<SecurityEvent>()

    fun submit(list: List<SecurityEvent>) {
        items.clear()
        items.addAll(list.reversed())
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): EventHolder {
        val binding = ItemEventBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return EventHolder(binding)
    }

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: EventHolder, position: Int) {
        holder.bind(items[position])
    }

    inner class EventHolder(private val binding: ItemEventBinding) : RecyclerView.ViewHolder(binding.root) {

        fun bind(event: SecurityEvent) {
            binding.eventCategory.text = event.category.displayName
            UiKit.applyPill(binding.eventLevel, event.level, event.level.label)
            binding.eventTime.text = TimeFormat.full(event.timestamp)
            binding.eventResult.text = event.result
            binding.eventDescription.text = event.description
            binding.eventMeta.text = "是否拦截：" + (if (event.blocked) "是" else "否") +
                " · 等级：" + event.level.label +
                " · 范围：" + event.category.scope.label +
                " · 来源：" + event.source +
                " · " + (if (event.acknowledged) "已确认" else "未确认")
            binding.root.setOnClickListener { onClick(event) }
        }
    }
}
