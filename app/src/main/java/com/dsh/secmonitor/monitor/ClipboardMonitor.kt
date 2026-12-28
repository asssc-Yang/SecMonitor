package com.dsh.secmonitor.monitor

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle

/**
 * 剪切板变化检测。
 *
 * 只使用公开 API：ClipboardManager.addPrimaryClipChangedListener / getPrimaryClipDescription。
 * 无需任何权限。
 *
 * 隐私与能力边界（重要）：
 * - **本应用从不读取剪切板内容**：只读取 ClipDescription（MIME 类型、是否被标记为敏感），
 *   不调用 getPrimaryClip()，因此不会拿到也不会记录用户复制的内容，也不会触发系统「已读取剪切板」提示；
 * - Android 10（API 29）及以上，应用不处于焦点时系统会限制剪切板访问，此时无法读取描述，只能知道「发生了变化」；
 * - 普通应用无法得知是哪个应用写入了剪切板，也无法检测有谁读取过剪切板；
 * - 只在应用界面处于前台期间监听（本应用不在后台偷偷观察剪切板）。
 */
class ClipboardMonitor(private val context: Context) {

    private var listener: ClipboardManager.OnPrimaryClipChangedListener? = null

    /** 由本应用发起的写入会带上该标记，用于区分「自身写入」与「外部写入」。 */
    @Volatile
    private var selfWritePending: Boolean = false

    fun register(onChanged: (ClipboardChange) -> Unit) {
        if (listener != null) return
        val manager = manager() ?: return
        val created = ClipboardManager.OnPrimaryClipChangedListener {
            val fromSelf = selfWritePending
            selfWritePending = false
            onChanged(readCurrent(fromSelf))
        }
        try {
            manager.addPrimaryClipChangedListener(created)
            listener = created
        } catch (t: Throwable) {
            listener = null
        }
    }

    /** 由本应用写入任意文本（例如复制身份配置）。写入会被标记为「本应用写入」，不会被误判为外部写入。 */
    fun writeText(label: String, text: String): Boolean {
        val manager = manager() ?: return false
        return try {
            selfWritePending = true
            manager.setPrimaryClip(ClipData.newPlainText(label, text))
            true
        } catch (t: Throwable) {
            selfWritePending = false
            false
        }
    }

    fun unregister() {
        val created = listener ?: return
        try {
            manager()?.removePrimaryClipChangedListener(created)
        } catch (t: Throwable) {
            // 忽略：注销失败不影响功能
        }
        listener = null
    }

    /** 写入一段测试内容，用于验证「剪切板变化」检测链路是否真的生效。 */
    fun writeTestClip(sensitive: Boolean): Boolean {
        val manager = manager() ?: return false
        return try {
            val clip = ClipData.newPlainText(
                "SecMonitor 测试",
                "SecMonitor 剪切板检测链路测试内容（请勿用于真实敏感信息）"
            )
            if (sensitive) {
                val extras = PersistableBundle()
                extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                clip.description.extras = extras
            }
            selfWritePending = true
            manager.setPrimaryClip(clip)
            true
        } catch (t: Throwable) {
            selfWritePending = false
            false
        }
    }

    private fun readCurrent(fromSelf: Boolean): ClipboardChange {
        val manager = manager()
        val description: ClipDescription? = try {
            manager?.primaryClipDescription
        } catch (t: Throwable) {
            null
        }
        val mimeTypes = if (description == null) {
            emptyList()
        } else {
            (0 until description.mimeTypeCount).mapNotNull { index ->
                try {
                    description.getMimeType(index)
                } catch (t: Throwable) {
                    null
                }
            }
        }
        val sensitive = try {
            description?.extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE) ?: false
        } catch (t: Throwable) {
            false
        }
        // 内容分类状态需要 Android 12（API 31）及以上；低版本保持 0（未执行分类）
        val classificationStatus = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            try {
                description?.classificationStatus ?: 0
            } catch (t: Throwable) {
                0
            }
        } else {
            0
        }
        return ClipboardChange(
            timestamp = System.currentTimeMillis(),
            descriptionReadable = description != null,
            mimeTypes = mimeTypes,
            sensitive = sensitive,
            classificationStatus = classificationStatus,
            fromSelf = fromSelf
        )
    }

    private fun manager(): ClipboardManager? =
        context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
}

/** 一次剪切板变化事件（只包含元数据，不含内容）。 */
data class ClipboardChange(
    val timestamp: Long,
    val descriptionReadable: Boolean,
    val mimeTypes: List<String>,
    val sensitive: Boolean,
    val classificationStatus: Int,
    val fromSelf: Boolean
)
