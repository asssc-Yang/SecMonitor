package com.dsh.secmonitor.core

/**
 * 屏幕共享 / 输入法 / 剪切板 三类检测的判定逻辑（纯函数，便于单元测试）。
 *
 * 统一原则：
 * 1. 只描述系统实际报告的事实；
 * 2. 明确写出「本应用无法知道什么」，避免把观测当结论；
 * 3. 无法判断时返回 [RiskLevel.UNKNOWN]（灰色），绝不返回「正常」。
 */

/** 输入法身份判定。 */
object ImeClassifier {

    data class Assessment(
        val level: RiskLevel,
        val isThirdParty: Boolean?,
        val title: String,
        val detail: String
    )

    fun assess(packageName: String, isSystemApp: Boolean?, enabledCount: Int): Assessment {
        if (packageName.isEmpty()) {
            return Assessment(
                level = RiskLevel.UNKNOWN,
                isThirdParty = null,
                title = "无法确认当前输入法",
                detail = "系统没有返回默认输入法信息，因此无法判断当前使用的是什么输入法。"
            )
        }
        if (isSystemApp == null) {
            return Assessment(
                level = RiskLevel.UNKNOWN,
                isThirdParty = null,
                title = "无法确认输入法来源",
                detail = "已读取到输入法包名 " + packageName + "，但无法确认它是否为系统预装应用（已启用输入法数量：" + enabledCount + "）。"
            )
        }
        if (isSystemApp) {
            return Assessment(
                level = RiskLevel.NORMAL,
                isThirdParty = false,
                title = "当前输入法为系统预装应用",
                detail = "包名 " + packageName + " 属于系统预装应用。这只说明来源是系统，不代表该输入法一定安全，也不代表它不会记录输入内容。"
            )
        }
        return Assessment(
            level = RiskLevel.NOTICE,
            isThirdParty = true,
            title = "当前输入法不是系统预装应用",
            detail = "包名 " + packageName + " 不是系统预装应用。输入法在系统设计上可以读取你在输入框中键入的内容，" +
                "本应用无法检测它是否记录、上传或分析这些内容。在输入密码等敏感信息前，请确认输入法来源可信。"
        )
    }
}

/** 剪切板变化判定（只使用元数据，从不读取剪切板内容）。 */
object ClipboardClassifier {

    data class Assessment(
        val level: RiskLevel,
        val category: EventCategory,
        val headline: String,
        val detail: String
    )

    fun assess(
        mimeTypes: List<String>,
        sensitive: Boolean,
        fromSelf: Boolean,
        descriptionReadable: Boolean
    ): Assessment {
        if (!descriptionReadable) {
            return Assessment(
                level = RiskLevel.UNKNOWN,
                category = EventCategory.CLIPBOARD_UNREADABLE,
                headline = "剪切板发生变化，但内容描述不可读",
                detail = "系统剪切板的内容发生了变化，但当前无法读取其类型信息。" +
                    "Android 10 及以上在应用不处于焦点时会限制剪切板访问，部分系统还会限制描述读取。" +
                    "这既不代表安全，也不代表存在风险。"
            )
        }
        val mime = if (mimeTypes.isEmpty()) "未知类型" else mimeTypes.joinToString(", ")
        val origin = if (fromSelf) {
            "本次写入由本应用发起（用于验证检测链路）"
        } else {
            "本次写入不是本应用发起的；普通应用无法得知是哪个应用写入，也无法检测有谁读取过剪切板"
        }
        return when {
            sensitive -> Assessment(
                level = RiskLevel.NOTICE,
                category = EventCategory.CLIPBOARD_SENSITIVE,
                headline = "剪切板中出现被系统标记为敏感的内容",
                detail = "内容类型：" + mime + "。系统已把该内容标记为敏感（EXTRA_IS_SENSITIVE），通常是密码或验证码。" +
                    origin + "。本应用只读取类型与标记，从不读取内容本身。"
            )
            fromSelf -> Assessment(
                level = RiskLevel.NORMAL,
                category = EventCategory.CLIPBOARD_CHANGED,
                headline = "剪切板已更新（本应用写入）",
                detail = "内容类型：" + mime + "。" + origin + "。"
            )
            else -> Assessment(
                level = RiskLevel.NOTICE,
                category = EventCategory.CLIPBOARD_CHANGED,
                headline = "检测到剪切板内容发生变化",
                detail = "内容类型：" + mime + "。" + origin + "。" +
                    "该提示只说明剪切板发生了变化，不构成对任何应用的指控。"
            )
        }
    }
}

/** 屏幕共享 / 投屏判定。 */
object DisplayShareClassifier {

    data class Assessment(
        val level: RiskLevel,
        val title: String,
        val detail: String
    )

    fun assess(
        sdkInt: Int,
        displayCount: Int,
        extraDisplays: List<String>,
        screenRecording: Boolean?,
        recordingApiAvailable: Boolean
    ): Assessment {
        if (screenRecording == true) {
            return Assessment(
                level = RiskLevel.EVENT,
                title = "系统报告屏幕正在被录制或共享",
                detail = "Android 15（API 35）及以上的系统回调报告：本应用所在屏幕的内容正在被录制、投屏或共享。" +
                    "屏幕上的任何内容都可能被对方看到。请停止敏感操作，或为需要保护的页面开启截图防护。"
            )
        }
        if (extraDisplays.isNotEmpty()) {
            return Assessment(
                level = RiskLevel.NOTICE,
                title = "检测到额外的显示设备（疑似投屏或外接显示）",
                detail = "系统当前报告 " + displayCount + " 个有效显示设备，其中非默认显示：" +
                    extraDisplays.joinToString("；") +
                    "。额外显示设备可能来自无线投屏、HDMI/DP 外接显示，也可能来自系统自带的虚拟显示（部分系统会常驻），" +
                    "本应用无法区分它们，也无法确认屏幕上正在共享什么内容。"
            )
        }
        if (recordingApiAvailable && screenRecording == false) {
            return Assessment(
                level = RiskLevel.NORMAL,
                title = "未检测到屏幕共享迹象",
                detail = "系统报告当前没有正在录制本屏幕（Android 15+ 官方回调），且未发现额外的显示设备。" +
                    "这只说明上述两项检测未发现迹象，不能证明不存在其他形式的屏幕共享。"
            )
        }
        if (recordingApiAvailable) {
            return Assessment(
                level = RiskLevel.UNKNOWN,
                title = "录制状态尚未上报",
                detail = "系统支持录制状态回调，但到目前为止还没有收到任何状态上报，因此不做判断。"
            )
        }
        return Assessment(
            level = RiskLevel.UNKNOWN,
            title = "无法完整确认屏幕共享状态",
            detail = "当前系统为 API " + sdkInt + "，不提供屏幕录制状态回调（需要 Android 15 / API 35 及以上），" +
                "且未发现额外显示设备。没有额外显示设备并不等于屏幕没有被共享。"
        )
    }
}

/** 系统录制状态回调值的解析。 */
object ScreenRecordingClassifier {

    /** 与 WindowManager.SCREEN_RECORDING_STATE_NOT_VISIBLE 一致（API 35 引入，值 = 0）。 */
    const val STATE_NOT_VISIBLE = 0

    /** 与 WindowManager.SCREEN_RECORDING_STATE_VISIBLE 一致（API 35 引入，值 = 1）。 */
    const val STATE_VISIBLE = 1

    /** @return null 表示无法识别的状态值，必须按「未知」处理。 */
    fun isRecording(state: Int): Boolean? = when (state) {
        STATE_VISIBLE -> true
        STATE_NOT_VISIBLE -> false
        else -> null
    }
}
