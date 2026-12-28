package com.dsh.secmonitor.core

/**
 * 「窗口与辅助功能」相关的设备行为状态。
 *
 * 这三项能力的灵感来自对学习通考试监考的取证分析（见 docs/CASE-STUDY-CHAOXING-EXAM.md）：
 * 无障碍服务列表、多窗口/画中画、离屏（切屏）统计，都是**零权限即可读取**的公开信号。
 *
 * 本项目的定位与之不同：只做**面向用户自己的本地监测**，
 * 不截屏取证、不上传数据、不申请任何监控类权限、也不给出"是否违规"的判定。
 */

/** 已启用的无障碍服务快照。 */
data class AccessibilitySnapshot(
    val enabledCount: Int = 0,
    /** 形如「服务名（包名）」的可读描述。 */
    val serviceLabels: List<String> = emptyList(),
    val readable: Boolean = false,
    val note: String = ""
)

/** 当前窗口模式。 */
enum class WindowMode(val label: String) {
    UNKNOWN("尚未确认"),
    FULLSCREEN("单窗口全屏"),
    MULTI_WINDOW("多窗口 / 分屏"),
    PICTURE_IN_PICTURE("画中画")
}

/**
 * 会话级「离屏」统计（相当于学习通 UserEvent 的本地版）。
 *
 * 只在本机保存、不上传；数值是中性统计，**不代表任何违规判断**。
 */
data class SessionSwitchStats(
    /** 本次会话离开前台（或失去焦点）的次数。 */
    val leaveCount: Int = 0,
    /** 已经累计离开的时长（不含正在进行中的这一次）。 */
    val totalAwayMs: Long = 0L,
    val lastLeaveAt: Long = 0L,
    val lastReturnAt: Long = 0L,
    /** 当前这一轮离开的开始时间；0 表示当前在前台。 */
    val awaySince: Long = 0L
) {
    val isAway: Boolean get() = awaySince > 0L

    /** 含当前这一次在内的累计离屏时长。 */
    fun effectiveAwayMs(now: Long): Long =
        if (awaySince > 0L && now > awaySince) totalAwayMs + (now - awaySince) else totalAwayMs

    fun markedAway(now: Long): SessionSwitchStats = copy(
        leaveCount = leaveCount + 1,
        lastLeaveAt = now,
        awaySince = now
    )

    fun markedReturned(now: Long): SessionSwitchStats = copy(
        totalAwayMs = totalAwayMs + if (awaySince > 0L && now > awaySince) now - awaySince else 0L,
        lastReturnAt = now,
        awaySince = 0L
    )
}

object DeviceBehaviorClassifier {

    data class Assessment(
        val level: RiskLevel,
        val title: String,
        val detail: String
    )

    /** 无障碍服务评估：为 0 是多数人的正常状态；有开启则提示能力边界，而不是指责。 */
    fun assessAccessibility(snapshot: AccessibilitySnapshot): Assessment = when {
        !snapshot.readable -> Assessment(
            level = RiskLevel.UNKNOWN,
            title = "无法读取无障碍服务状态",
            detail = "系统没有返回无障碍服务列表（" + snapshot.note.ifEmpty { "原因未知" } + "），因此不做判断。"
        )
        snapshot.enabledCount == 0 -> Assessment(
            level = RiskLevel.NORMAL,
            title = "当前没有已启用的无障碍服务",
            detail = "未检测到任何已启用的无障碍服务。这是多数设备的正常状态。"
        )
        else -> Assessment(
            level = RiskLevel.NOTICE,
            title = "检测到 " + snapshot.enabledCount + " 个已启用的无障碍服务",
            detail = "已启用：" + snapshot.serviceLabels.joinToString("；") + "。" +
                "无障碍服务在系统设计上可以读取屏幕内容、模拟点击与输入，本应用无法限制其行为。" +
                "如果你本人没有开启这些服务（例如屏幕阅读器、自动化工具），建议在系统设置中检查。"
        )
    }

    /** 窗口模式评估。 */
    fun assessWindow(mode: WindowMode): Assessment = when (mode) {
        WindowMode.UNKNOWN -> Assessment(
            level = RiskLevel.UNKNOWN,
            title = "窗口模式尚未确认",
            detail = "还没有收到窗口模式回调，不做判断。"
        )
        WindowMode.FULLSCREEN -> Assessment(
            level = RiskLevel.NORMAL,
            title = "当前为单窗口全屏",
            detail = "应用处于普通全屏单窗口状态。"
        )
        WindowMode.MULTI_WINDOW -> Assessment(
            level = RiskLevel.NOTICE,
            title = "当前处于多窗口 / 分屏",
            detail = "系统报告当前处于多窗口或分屏状态。这是状态事实，不代表异常；" +
                "但在分屏下本应用的界面可能同时被其他窗口看到，敏感页面建议切回全屏。"
        )
        WindowMode.PICTURE_IN_PICTURE -> Assessment(
            level = RiskLevel.NOTICE,
            title = "当前处于画中画",
            detail = "系统报告当前窗口处于画中画模式，界面被缩小悬浮显示。这同样是状态事实，不代表异常。"
        )
    }

    /** 会话离屏统计评估（中性描述，不给违规结论）。 */
    fun assessSession(stats: SessionSwitchStats, now: Long): Assessment {
        val totalMs = stats.effectiveAwayMs(now)
        val totalSeconds = totalMs / 1000L
        return if (stats.leaveCount == 0) {
            Assessment(
                level = RiskLevel.NORMAL,
                title = "本次会话未离开过应用",
                detail = "自本次会话开始以来，应用没有进入过后台，也没有失去过窗口焦点。"
            )
        } else {
            Assessment(
                level = RiskLevel.NOTICE,
                title = "本次会话已离屏 " + stats.leaveCount + " 次",
                detail = "累计离屏 " + totalSeconds + " 秒" +
                    (if (stats.isAway) "（当前仍在离屏中）" else "") + "。" +
                    "统计范围仅限本机本次会话，不上传、不与会话外数据比对；" +
                    "离屏本身是中性事实（接电话、看时间都会发生），本应用不据此做任何违规判断。"
            )
        }
    }
}
