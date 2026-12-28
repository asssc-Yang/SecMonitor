package com.dsh.secmonitor.state

import android.content.Context
import android.util.Log
import com.dsh.secmonitor.core.EventCategory
import com.dsh.secmonitor.core.EventLogPolicy
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.SecurityEvent
import org.json.JSONArray
import org.json.JSONObject

/**
 * 风险事件记录的本地持久化。
 *
 * 只使用 SharedPreferences（应用私有目录）保存 JSON 字符串：
 * - 不申请存储权限；
 * - 不申请网络权限，不上传任何数据；
 * - 卸载应用即删除全部记录。
 */
class EventStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun load(): List<SecurityEvent> {
        val raw = prefs.getString(KEY_EVENTS, null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            val result = ArrayList<SecurityEvent>(array.length())
            for (i in 0 until array.length()) {
                val obj = array.optJSONObject(i) ?: continue
                val category = EventCategory.fromId(obj.optString(FIELD_CATEGORY)) ?: continue
                result.add(
                    SecurityEvent(
                        id = obj.optLong(FIELD_ID),
                        timestamp = obj.optLong(FIELD_TIMESTAMP),
                        category = category,
                        level = RiskLevel.fromId(obj.optString(FIELD_LEVEL)),
                        result = obj.optString(FIELD_RESULT),
                        blocked = obj.optBoolean(FIELD_BLOCKED, false),
                        description = obj.optString(FIELD_DESCRIPTION),
                        source = obj.optString(FIELD_SOURCE),
                        acknowledged = obj.optBoolean(FIELD_ACKNOWLEDGED, false)
                    )
                )
            }
            result
        } catch (t: Throwable) {
            Log.w(TAG, "读取本地事件记录失败，将重新开始记录", t)
            emptyList()
        }
    }

    fun save(events: List<SecurityEvent>) {
        try {
            val array = JSONArray()
            events.forEach { event ->
                array.put(
                    JSONObject().apply {
                        put(FIELD_ID, event.id)
                        put(FIELD_TIMESTAMP, event.timestamp)
                        put(FIELD_CATEGORY, event.category.id)
                        put(FIELD_LEVEL, event.level.id)
                        put(FIELD_RESULT, event.result)
                        put(FIELD_BLOCKED, event.blocked)
                        put(FIELD_DESCRIPTION, event.description)
                        put(FIELD_SOURCE, event.source)
                        put(FIELD_ACKNOWLEDGED, event.acknowledged)
                    }
                )
            }
            prefs.edit().putString(KEY_EVENTS, array.toString()).apply()
        } catch (t: Throwable) {
            Log.w(TAG, "保存本地事件记录失败", t)
        }
    }

    fun clear() {
        prefs.edit().remove(KEY_EVENTS).apply()
    }

    /** 本地自增 ID 计数器，保证记录在重启后仍然唯一且有序。 */
    fun nextId(events: List<SecurityEvent>): Long =
        (events.maxOfOrNull { it.id } ?: 0L) + 1L

    companion object {
        private const val TAG = "EventStore"
        private const val PREFS_NAME = "secmonitor_history"
        private const val KEY_EVENTS = "events_json"

        private const val FIELD_ID = "id"
        private const val FIELD_TIMESTAMP = "ts"
        private const val FIELD_CATEGORY = "category"
        private const val FIELD_LEVEL = "level"
        private const val FIELD_RESULT = "result"
        private const val FIELD_BLOCKED = "blocked"
        private const val FIELD_DESCRIPTION = "description"
        private const val FIELD_SOURCE = "source"
        private const val FIELD_ACKNOWLEDGED = "acknowledged"

        /** 供测试使用：验证容量上限常量与策略保持一致。 */
        val maxEvents: Int get() = EventLogPolicy.MAX_EVENTS
    }
}
