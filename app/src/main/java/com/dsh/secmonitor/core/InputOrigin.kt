package com.dsh.secmonitor.core

/**
 * 输入内容的来源：最近一次内容变化是通过哪条通道进入输入框的。
 *
 * Android 上「键入」与「粘贴」走的是两条**不同的**通道，这是本检测能够成立的依据：
 * - 输入法（软键盘 / 实体键盘 / 候选词 / 输入法自带剪贴板）通过
 *   InputConnection.commitText / setComposingText / sendKeyEvent 写入文本；
 * - 系统的粘贴操作（长按菜单、浮动工具栏、Ctrl+V）由 TextView 直接改写 Editable，
 *   **不经过** InputConnection，因此可以与键入区分开。
 *
 * 必须如实说明的边界（界面上也会写明）：
 * 1. 输入法自带的剪贴板、常用语、联想词同样走输入法通道，**无法**与人工键入区分；
 * 2. 自动填充（密码管理器）、拖拽、无障碍服务、代码直接 setText 等途径既不走粘贴菜单、
 *    也不走输入法通道，只能标注为「来源未知」，**不能**判定为粘贴；
 * 3. 本应用不读取剪贴板内容，因此只知道「发生了粘贴」，不知道粘贴了什么。
 */
enum class InputOrigin(val label: String) {
    NONE("尚未输入"),
    TYPED("键入"),
    PASTED("粘贴"),
    DRAGGED("拖拽"),
    PROGRAMMATIC("程序设置"),
    CLEARED("已清空"),
    UNKNOWN_SOURCE("来源未知")
}

/** 一次输入变化事件的观测结果（只包含通道与长度，不含内容本身）。 */
data class InputObservation(
    val origin: InputOrigin,
    val insertedLength: Int,
    val currentLength: Int,
    val containsPasteNow: Boolean,
    val timestamp: Long
)

object InputOriginClassifier {

    /** 判定结果。 */
    data class Assessment(
        val origin: InputOrigin,
        val level: RiskLevel,
        val title: String,
        val detail: String
    )

    /**
     * 纯函数：根据「前后文本 + 三条通道标记」判定本次变化的来源。
     *
     * 顺序很重要：清空 > 粘贴 > 拖拽 > 输入法通道 > 程序设置 > 未知。
     */
    fun classify(
        previousText: CharSequence?,
        currentText: CharSequence?,
        imeChannel: Boolean,
        pasteAction: Boolean,
        dragAction: Boolean,
        programmatic: Boolean
    ): InputOrigin {
        val previous = previousText?.toString().orEmpty()
        val current = currentText?.toString().orEmpty()
        if (current.isEmpty() && previous.isNotEmpty()) return InputOrigin.CLEARED
        if (pasteAction) return InputOrigin.PASTED
        if (dragAction) return InputOrigin.DRAGGED
        if (imeChannel) return InputOrigin.TYPED
        if (programmatic) return InputOrigin.PROGRAMMATIC
        return InputOrigin.UNKNOWN_SOURCE
    }

    /** 生成界面文案。 */
    fun assess(origin: InputOrigin, insertedLength: Int): Assessment = when (origin) {
        InputOrigin.NONE -> Assessment(
            origin = origin,
            level = RiskLevel.UNKNOWN,
            title = "尚未输入",
            detail = "输入框为空，还没有可判断的输入事件。输入内容后会实时显示最近一次变化是通过哪条通道进入的。"
        )

        InputOrigin.TYPED -> Assessment(
            origin = origin,
            level = RiskLevel.NORMAL,
            title = "键入（输入法通道）",
            detail = "最近一次内容变化由输入法通道写入（commitText / setComposingText / 按键）。" +
                "注意：输入法自带的剪贴板、常用语、联想词也走这条通道，因此本应用无法把它与人工敲键区分开。"
        )

        InputOrigin.PASTED -> Assessment(
            origin = origin,
            level = RiskLevel.NOTICE,
            title = "检测到粘贴输入",
            detail = "本次内容变化来自系统粘贴操作（长按菜单 / 浮动工具栏 / Ctrl+V），也就是来自系统剪贴板，插入 " +
                insertedLength + " 个字符。本应用不读取剪贴板内容，因此只知道发生了粘贴，不知道粘贴的是什么。" +
                "另外：通过输入法自带剪贴板插入的内容会被算作「键入」，不在本提示范围内。"
        )

        InputOrigin.DRAGGED -> Assessment(
            origin = origin,
            level = RiskLevel.NOTICE,
            title = "检测到拖拽输入",
            detail = "本次内容变化来自拖放操作（把一个文本选区拖进本输入框）。这不是系统粘贴操作，" +
                "但同样不是键入，内容可能来自其他应用。"
        )

        InputOrigin.PROGRAMMATIC -> Assessment(
            origin = origin,
            level = RiskLevel.STATUS,
            title = "内容由程序设置",
            detail = "本次内容变化由本应用代码写入（例如清空按钮、撤销/重做或状态恢复），不是用户输入。"
        )

        InputOrigin.CLEARED -> Assessment(
            origin = origin,
            level = RiskLevel.STATUS,
            title = "输入框已清空",
            detail = "输入框内容已被清空，之前的粘贴标记也随之移除。历史统计仍然保留，便于回看本次会话中出现过多少次粘贴。"
        )

        InputOrigin.UNKNOWN_SOURCE -> Assessment(
            origin = origin,
            level = RiskLevel.UNKNOWN,
            title = "内容来源未知",
            detail = "本次内容变化既没有经过输入法通道，也没有触发系统粘贴操作，因此无法判断它来自哪里。" +
                "可能的原因：自动填充（密码管理器）、拖拽、无障碍服务、或其他应用/系统组件写入。" +
                "本应用不会把它判定为粘贴——无法判断时保持未知，而不是猜测。"
        )
    }

    /** 汇总统计文案：会话内各类来源的次数。 */
    fun summarize(typedCount: Int, pastedCount: Int, draggedCount: Int, unknownCount: Int): String =
        "本次会话统计：键入 " + typedCount + " 次 · 粘贴 " + pastedCount + " 次 · 拖拽 " + draggedCount +
            " 次 · 来源未知 " + unknownCount + " 次"
}
