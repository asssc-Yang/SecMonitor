package com.dsh.secmonitor.core

/**
 * 事件入库策略：去重 + 容量上限。
 *
 * 目的：轮询 / 连续回调不会产生重复记录，避免"提示轰炸"和重复日志。
 */
object EventLogPolicy {

    /** 相同类别 + 相同等级 + 相同结果在 [DEDUPE_WINDOW_MS] 内只记录一次。 */
    const val DEDUPE_WINDOW_MS = 1000L

    /** 本地最多保留的事件条数（超出后丢弃最旧的记录）。 */
    const val MAX_EVENTS = 200

    /**
     * 判断 [candidate] 是否属于重复记录。
     * 纯函数，便于单元测试。
     */
    fun isDuplicate(existing: List<SecurityEvent>, candidate: SecurityEvent): Boolean {
        val last = existing.lastOrNull() ?: return false
        if (last.category != candidate.category) return false
        if (last.level != candidate.level) return false
        if (last.result != candidate.result) return false
        val delta = candidate.timestamp - last.timestamp
        return delta in 0..DEDUPE_WINDOW_MS
    }

    /**
     * 返回加入 [candidate] 之后的事件列表。
     * 重复记录直接返回原列表（不产生新记录），超过上限时裁剪最旧记录。
     */
    fun apply(existing: List<SecurityEvent>, candidate: SecurityEvent): List<SecurityEvent> {
        if (isDuplicate(existing, candidate)) return existing
        val appended = existing + candidate
        return if (appended.size <= MAX_EVENTS) appended else appended.takeLast(MAX_EVENTS)
    }
}
