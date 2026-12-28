package com.dsh.secmonitor.ui

import android.content.Context
import android.os.Bundle
import android.os.Parcelable
import android.os.SystemClock
import android.text.Editable
import android.text.Spanned
import android.text.TextWatcher
import android.text.style.BackgroundColorSpan
import android.util.AttributeSet
import android.view.DragEvent
import android.view.KeyEvent
import android.view.inputmethod.CompletionInfo
import android.view.inputmethod.CorrectionInfo
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputConnectionWrapper
import androidx.appcompat.widget.AppCompatEditText
import androidx.core.content.ContextCompat
import com.dsh.secmonitor.R
import com.dsh.secmonitor.core.InputObservation
import com.dsh.secmonitor.core.InputOrigin
import com.dsh.secmonitor.core.InputOriginClassifier

/**
 * 能区分「键入」与「粘贴」的输入框。
 *
 * 原理（全部使用公开 API，无需任何权限）：
 * 1. **键入通道**：输入法通过 [InputConnection] 的 commitText / setComposingText / sendKeyEvent
 *    写入文本。这里用 [InputConnectionWrapper] 包一层，在这些调用前后打标记；
 * 2. **粘贴通道**：系统的粘贴操作（长按菜单、浮动工具栏、Ctrl+V）由 TextView 直接改写 Editable，
 *    会先经过 [onTextContextMenuItem]，但**不会**经过 InputConnection；
 * 3. 于是在文本变化回调里比较两个标记，就能判定这次变化是键入还是粘贴——
 *    **不需要读取剪贴板内容**（本应用从不调用 getPrimaryClip）。
 *
 * 其它可识别的通道：拖拽（[onDragEvent]）、程序设置（清空/撤销/状态恢复）。
 * 三者都不是的，一律标注为「来源未知」，绝不猜成粘贴。
 */
class PasteAwareEditText @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = androidx.appcompat.R.attr.editTextStyle
) : AppCompatEditText(context, attrs, defStyleAttr) {

    /** 粘贴片段高亮标记类型（独立类型便于精确统计当前文本中是否仍有粘贴内容）。 */
    class PasteMarkSpan(color: Int) : BackgroundColorSpan(color)

    /** 每次内容变化都会回调（主线程，实时）。 */
    var onInputObserved: ((InputObservation) -> Unit)? = null

    /** 是否用背景色标记粘贴进来的片段。 */
    var highlightPastedText: Boolean = true
        set(value) {
            field = value
            if (!value) clearPasteMarks()
        }

    private var lastText: String = ""
    private var pendingInsertStart = -1
    private var pendingInsertCount = 0
    private var pasteActionPending = false
    private var dragActionPending = false
    private var programmaticPending = false
    private var imeChannelDepth = 0
    private var imeChannelUntil = 0L

    private val watcher = object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit

        override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
            pendingInsertStart = start
            pendingInsertCount = count
        }

        override fun afterTextChanged(s: Editable?) {
            handleTextChanged(s)
        }
    }

    init {
        addTextChangedListener(watcher)
        lastText = text?.toString().orEmpty()
    }

    // ---------------------------------------------------------------------
    // 对外操作
    // ---------------------------------------------------------------------

    /** 清空按钮使用：清空内容并按「已清空」上报。 */
    fun clearWithTracking() {
        if (text.isNullOrEmpty()) {
            onInputObserved?.invoke(
                InputObservation(
                    origin = InputOrigin.CLEARED,
                    insertedLength = 0,
                    currentLength = 0,
                    containsPasteNow = false,
                    timestamp = System.currentTimeMillis()
                )
            )
            return
        }
        setText("")
        setSelection(0)
    }

    /** 当前文本中是否仍然存在粘贴片段的标记。 */
    fun hasPasteMarks(): Boolean {
        val editable = text
        if (editable == null || editable.isEmpty()) return false
        return try {
            editable.getSpans(0, editable.length, PasteMarkSpan::class.java).isNotEmpty()
        } catch (t: Throwable) {
            false
        }
    }

    // ---------------------------------------------------------------------
    // 判定核心
    // ---------------------------------------------------------------------

    private fun handleTextChanged(editable: Editable?) {
        val current = editable?.toString().orEmpty()
        val previous = lastText
        lastText = current

        val imeChannel = imeChannelDepth > 0 || SystemClock.uptimeMillis() <= imeChannelUntil
        val paste = pasteActionPending
        val drag = dragActionPending
        val programmatic = programmaticPending
        pasteActionPending = false
        dragActionPending = false
        programmaticPending = false

        val origin = InputOriginClassifier.classify(
            previousText = previous,
            currentText = current,
            imeChannel = imeChannel,
            pasteAction = paste,
            dragAction = drag,
            programmatic = programmatic
        )

        val inserted = if (current.length > previous.length) {
            current.length - previous.length
        } else {
            pendingInsertCount
        }

        if (origin == InputOrigin.PASTED && highlightPastedText && editable != null) {
            markPasteRange(editable, pendingInsertStart, pendingInsertCount)
        }
        if (origin == InputOrigin.CLEARED) {
            clearPasteMarks()
        }

        onInputObserved?.invoke(
            InputObservation(
                origin = origin,
                insertedLength = inserted,
                currentLength = current.length,
                containsPasteNow = hasPasteMarks(),
                timestamp = System.currentTimeMillis()
            )
        )
    }

    private fun markPasteRange(editable: Editable, start: Int, count: Int) {
        if (start < 0 || count <= 0) return
        val end = (start + count).coerceAtMost(editable.length)
        if (end <= start) return
        try {
            editable.setSpan(
                PasteMarkSpan(ContextCompat.getColor(context, R.color.risk_notice_container)),
                start,
                end,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
            )
        } catch (t: Throwable) {
            // 标记失败不影响检测结果，忽略
        }
    }

    private fun clearPasteMarks() {
        val editable = text ?: return
        try {
            val spans = editable.getSpans(0, editable.length, PasteMarkSpan::class.java)
            spans.forEach { editable.removeSpan(it) }
        } catch (t: Throwable) {
            // 忽略
        }
    }

    // ---------------------------------------------------------------------
    // 通道标记
    // ---------------------------------------------------------------------

    /** 粘贴菜单（含 Ctrl+V、浮动工具栏、长按菜单）。 */
    override fun onTextContextMenuItem(id: Int): Boolean {
        when (id) {
            android.R.id.paste, android.R.id.pasteAsPlainText -> pasteActionPending = true
            android.R.id.undo, android.R.id.redo -> programmaticPending = true
        }
        return super.onTextContextMenuItem(id)
    }

    override fun onDragEvent(event: DragEvent?): Boolean {
        dragActionPending = true
        return super.onDragEvent(event)
    }

    /** Activity 重建时的文本恢复不算用户输入。 */
    override fun onRestoreInstanceState(state: Parcelable?) {
        programmaticPending = true
        try {
            super.onRestoreInstanceState(state)
        } finally {
            programmaticPending = false
            lastText = text?.toString().orEmpty()
        }
    }

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection? {
        val base = super.onCreateInputConnection(outAttrs) ?: return null
        return TrackingInputConnection(base)
    }

    private fun beginImeChannel() {
        imeChannelDepth++
        imeChannelUntil = SystemClock.uptimeMillis() + IME_CHANNEL_WINDOW_MS
    }

    private fun endImeChannel() {
        imeChannelDepth = (imeChannelDepth - 1).coerceAtLeast(0)
    }

    /**
     * 包装输入法通道。
     *
     * 文本的真正改写发生在 super 调用内部（同步），因此在调用前后打标记可以精确覆盖到
     * 由输入法引起的文本变化；同时保留一个很短的时间窗，用于兼容异步分发的实现。
     */
    private inner class TrackingInputConnection(target: InputConnection) :
        InputConnectionWrapper(target, false) {

        override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean {
            beginImeChannel()
            return try {
                super.commitText(text, newCursorPosition)
            } finally {
                endImeChannel()
            }
        }

        override fun setComposingText(text: CharSequence?, newCursorPosition: Int): Boolean {
            beginImeChannel()
            return try {
                super.setComposingText(text, newCursorPosition)
            } finally {
                endImeChannel()
            }
        }

        override fun commitCompletion(text: CompletionInfo?): Boolean {
            beginImeChannel()
            return try {
                super.commitCompletion(text)
            } finally {
                endImeChannel()
            }
        }

        override fun commitCorrection(text: CorrectionInfo?): Boolean {
            beginImeChannel()
            return try {
                super.commitCorrection(text)
            } finally {
                endImeChannel()
            }
        }

        override fun performPrivateCommand(action: String?, data: Bundle?): Boolean {
            beginImeChannel()
            return try {
                super.performPrivateCommand(action, data)
            } finally {
                endImeChannel()
            }
        }

        override fun sendKeyEvent(event: KeyEvent?): Boolean {
            beginImeChannel()
            return try {
                super.sendKeyEvent(event)
            } finally {
                endImeChannel()
            }
        }

        override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
            beginImeChannel()
            return try {
                super.deleteSurroundingText(beforeLength, afterLength)
            } finally {
                endImeChannel()
            }
        }

        override fun deleteSurroundingTextInCodePoints(beforeLength: Int, afterLength: Int): Boolean {
            beginImeChannel()
            return try {
                super.deleteSurroundingTextInCodePoints(beforeLength, afterLength)
            } finally {
                endImeChannel()
            }
        }
    }

    private companion object {
        /** 兼容异步分发实现的时间窗（毫秒）。 */
        const val IME_CHANNEL_WINDOW_MS = 30L
    }
}
