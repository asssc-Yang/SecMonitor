package com.dsh.secmonitor.ui

import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.dsh.secmonitor.R
import com.dsh.secmonitor.core.ClipboardClassifier
import com.dsh.secmonitor.core.DisplayShareClassifier
import com.dsh.secmonitor.core.ImeClassifier
import com.dsh.secmonitor.core.ImeVisibility
import com.dsh.secmonitor.core.InputOriginClassifier
import com.dsh.secmonitor.core.RiskConfig
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.TimeFormat
import com.dsh.secmonitor.databinding.ActivityPrivacyMonitorBinding
import com.dsh.secmonitor.state.MonitorRepository
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.launch

/**
 * 隐私检测页：屏幕共享 / 投屏、输入法、剪切板。
 *
 * 三块内容都遵循同一条原则：只展示系统实际报告的内容，
 * 并明确写出「本应用无法知道什么」，无法判断时统一显示为灰色未知。
 */
class PrivacyMonitorActivity : BaseMonitoredActivity() {

    private lateinit var binding: ActivityPrivacyMonitorBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityPrivacyMonitorBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.toolbar.setNavigationOnClickListener { finish() }
        binding.btnRefresh.setOnClickListener { MonitorRepository.refreshPrivacyState() }
        binding.btnImeSettings.setOnClickListener { openImeSettings() }
        binding.btnWriteClip.setOnClickListener { writeClipTest(sensitive = false) }
        binding.btnWriteSensitiveClip.setOnClickListener { writeClipTest(sensitive = true) }

        binding.inputNormal.setOnFocusChangeListener { _, _ -> render() }
        binding.inputPassword.setOnFocusChangeListener { _, _ -> render() }

        // 输入来源检测：输入框每次内容变化都会实时回调（键入 / 粘贴 / 拖拽 / 未知）
        binding.inputOrigin.onInputObserved = { observation ->
            MonitorRepository.onInputObserved(observation)
        }
        binding.btnClearInput.setOnClickListener { binding.inputOrigin.clearWithTracking() }
        binding.switchHighlight.isChecked = binding.inputOrigin.highlightPastedText
        binding.switchHighlight.setOnCheckedChangeListener { _, checked ->
            binding.inputOrigin.highlightPastedText = checked
            render()
        }

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { MonitorRepository.state.collect { render() } }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        MonitorRepository.refreshPrivacyState()
    }

    // ---------------------------------------------------------------------

    private fun render() {
        if (!::binding.isInitialized) return
        val state = MonitorRepository.state.value
        renderInputOrigin()
        renderScreenShare()
        renderIme()
        renderClipboard()
        renderPasswordWarning()
    }

    private fun renderScreenShare() {
        val state = MonitorRepository.state.value
        val share = state.displayShare
        val assessment = DisplayShareClassifier.assess(
            sdkInt = Build.VERSION.SDK_INT,
            displayCount = share.displayCount,
            extraDisplays = share.extraDisplays,
            screenRecording = share.screenRecording,
            recordingApiAvailable = share.recordingApiAvailable
        )
        UiKit.applyLevelCard(binding.shareCard, assessment.level)
        val onContainer = RiskConfig.onContainerColor(this, assessment.level)
        binding.shareTitle.text = assessment.title
        binding.shareTitle.setTextColor(onContainer)
        binding.shareBody.setTextColor(onContainer)
        binding.shareBody.text = assessment.detail

        binding.displayList.removeAllViews()
        if (!share.displayScanOk) {
            val row = UiKit.addStatusRow(binding.displayList, "显示设备扫描")
            UiKit.renderStatusRow(row, "无法获取显示设备信息", RiskLevel.UNKNOWN)
        } else if (share.descriptions.isEmpty()) {
            val row = UiKit.addStatusRow(binding.displayList, "显示设备扫描")
            UiKit.renderStatusRow(row, "系统没有返回任何有效显示设备", RiskLevel.UNKNOWN)
        } else {
            share.descriptions.forEachIndexed { index, description ->
                val row = UiKit.addStatusRow(binding.displayList, "显示设备 " + (index + 1))
                val isExtra = share.extraDisplays.contains(description)
                UiKit.renderStatusRow(
                    row,
                    description,
                    if (isExtra) RiskLevel.NOTICE else RiskLevel.STATUS
                )
            }
        }
        val recordingRow = UiKit.addStatusRow(binding.displayList, "系统录制状态回调")
        val recordingValue = when {
            !share.recordingApiAvailable -> "不支持（需要 Android 15 / API 35 及以上）" +
                if (share.recordingNote.isNotEmpty()) " · " + share.recordingNote else ""
            share.screenRecording == true -> "系统报告：正在录制或共享本屏幕"
            share.screenRecording == false -> "系统报告：当前没有录制或共享本屏幕"
            else -> "已注册回调，但尚未收到任何状态上报"
        }
        val recordingLevel = when {
            !share.recordingApiAvailable -> RiskLevel.CAPABILITY
            share.screenRecording == true -> RiskLevel.EVENT
            share.screenRecording == false -> RiskLevel.NORMAL
            else -> RiskLevel.UNKNOWN
        }
        UiKit.renderStatusRow(recordingRow, recordingValue, recordingLevel)
    }

    private fun renderIme() {
        val state = MonitorRepository.state.value
        val ime = state.ime
        val assessment = ImeClassifier.assess(
            packageName = ime.defaultImePackage,
            isSystemApp = ime.defaultImeIsSystem,
            enabledCount = ime.enabledImeCount
        )
        UiKit.applyLevelCard(binding.imeCard, assessment.level)
        val onContainer = RiskConfig.onContainerColor(this, assessment.level)
        binding.imeTitle.text = assessment.title
        binding.imeTitle.setTextColor(onContainer)
        binding.imeBody.setTextColor(onContainer)
        binding.imeBody.text = assessment.detail

        binding.imeList.removeAllViews()
        val defaultRow = UiKit.addStatusRow(binding.imeList, "系统默认输入法")
        UiKit.renderStatusRow(
            defaultRow,
            if (ime.readable) ime.defaultImeLabel + "（" + ime.defaultImeId + "）" else "无法读取",
            if (ime.readable) assessment.level else RiskLevel.UNKNOWN
        )
        val originRow = UiKit.addStatusRow(binding.imeList, "输入法来源")
        UiKit.renderStatusRow(
            originRow,
            when (ime.defaultImeIsSystem) {
                true -> "系统预装应用"
                false -> "第三方应用（非系统预装）"
                null -> "无法确认"
            },
            when (ime.defaultImeIsSystem) {
                true -> RiskLevel.NORMAL
                false -> RiskLevel.NOTICE
                null -> RiskLevel.UNKNOWN
            }
        )
        val visibilityRow = UiKit.addStatusRow(binding.imeList, "输入法面板")
        UiKit.renderStatusRow(
            visibilityRow,
            ime.visibility.label + "（来自窗口 WindowInsets 回调）",
            when (ime.visibility) {
                ImeVisibility.VISIBLE -> RiskLevel.GUARDED
                ImeVisibility.HIDDEN -> RiskLevel.STATUS
                ImeVisibility.UNKNOWN -> RiskLevel.UNKNOWN
            }
        )
        val subtypeRow = UiKit.addStatusRow(binding.imeList, "当前输入法子类型")
        UiKit.renderStatusRow(
            subtypeRow,
            ime.currentSubtypeLabel ?: "系统未提供",
            if (ime.currentSubtypeLabel == null) RiskLevel.UNKNOWN else RiskLevel.STATUS
        )
        val countRow = UiKit.addStatusRow(binding.imeList, "已启用输入法数量")
        UiKit.renderStatusRow(
            countRow,
            ime.enabledImeCount.toString() + " 个" + if (ime.note.isNotEmpty()) " · " + ime.note else "",
            RiskLevel.STATUS
        )

        val enabled = MonitorRepository.enabledImeDescriptions()
        if (enabled.isNotEmpty()) {
            val header = UiKit.addStatusRow(binding.imeList, "已启用输入法列表")
            UiKit.renderStatusRow(
                header,
                enabled.joinToString("\n"),
                if (ime.thirdPartyImePackages.isEmpty()) RiskLevel.NORMAL else RiskLevel.NOTICE
            )
        }
        if (ime.thirdPartyImePackages.isNotEmpty()) {
            val thirdRow = UiKit.addStatusRow(binding.imeList, "第三方输入法")
            UiKit.renderStatusRow(
                thirdRow,
                ime.thirdPartyImePackages.joinToString(", ") +
                    " · 输入法可以读取输入框内容，本应用无法检测其是否记录或上传",
                RiskLevel.NOTICE
            )
        }
    }

    private fun renderClipboard() {
        val clipboard = MonitorRepository.state.value.clipboard
        if (clipboard.changeCount == 0) {
            UiKit.applyLevelCard(binding.clipCard, RiskLevel.UNKNOWN)
            val onContainer = RiskConfig.onContainerColor(this, RiskLevel.UNKNOWN)
            binding.clipTitle.text = "尚未观察到剪切板变化"
            binding.clipTitle.setTextColor(onContainer)
            binding.clipBody.setTextColor(onContainer)
            binding.clipBody.text = "本应用只在界面处于前台期间监听剪切板。你可以用下方按钮写入测试内容，" +
                "验证检测链路是否真的生效。"
        } else {
            val assessment = ClipboardClassifier.assess(
                mimeTypes = clipboard.mimeTypes,
                sensitive = clipboard.sensitive,
                fromSelf = clipboard.fromSelf,
                descriptionReadable = clipboard.descriptionReadable
            )
            UiKit.applyLevelCard(binding.clipCard, assessment.level)
            val onContainer = RiskConfig.onContainerColor(this, assessment.level)
            binding.clipTitle.text = assessment.headline
            binding.clipTitle.setTextColor(onContainer)
            binding.clipBody.setTextColor(onContainer)
            binding.clipBody.text = assessment.detail
        }

        binding.clipList.removeAllViews()
        val timeRow = UiKit.addStatusRow(binding.clipList, "最近一次变化时间")
        UiKit.renderStatusRow(
            timeRow,
            if (clipboard.lastChangedAt > 0L) TimeFormat.full(clipboard.lastChangedAt) else "尚无记录",
            if (clipboard.lastChangedAt > 0L) RiskLevel.STATUS else RiskLevel.UNKNOWN
        )
        val countRow = UiKit.addStatusRow(binding.clipList, "累计观察到的变化次数")
        UiKit.renderStatusRow(countRow, clipboard.changeCount.toString() + " 次", RiskLevel.STATUS)
        val mimeRow = UiKit.addStatusRow(binding.clipList, "内容类型（不读取内容）")
        UiKit.renderStatusRow(
            mimeRow,
            if (!clipboard.descriptionReadable) {
                "不可读（Android 10+ 应用不在焦点时系统会限制剪切板访问）"
            } else if (clipboard.mimeTypes.isEmpty()) {
                "系统未提供类型"
            } else {
                clipboard.mimeTypes.joinToString(", ")
            },
            if (clipboard.descriptionReadable) RiskLevel.STATUS else RiskLevel.UNKNOWN
        )
        val sensitiveRow = UiKit.addStatusRow(binding.clipList, "是否被系统标记为敏感")
        UiKit.renderStatusRow(
            sensitiveRow,
            if (clipboard.sensitive) "是（EXTRA_IS_SENSITIVE）" else "否或无法判断",
            if (clipboard.sensitive) RiskLevel.NOTICE else RiskLevel.STATUS
        )
        val originRow = UiKit.addStatusRow(binding.clipList, "写入来源")
        UiKit.renderStatusRow(
            originRow,
            when {
                !clipboard.descriptionReadable -> "无法判断"
                clipboard.fromSelf -> "本应用（测试写入）"
                else -> "本应用之外的操作；具体是哪个应用无法得知"
            },
            if (clipboard.descriptionReadable) RiskLevel.STATUS else RiskLevel.UNKNOWN
        )
    }

    private fun renderInputOrigin() {
        val snapshot = MonitorRepository.state.value.inputOrigin
        val assessment = InputOriginClassifier.assess(snapshot.origin, snapshot.lastInsertedLength)
        UiKit.applyLevelCard(binding.originCard, assessment.level)
        val onContainer = RiskConfig.onContainerColor(this, assessment.level)
        binding.originTitle.text = assessment.title
        binding.originTitle.setTextColor(onContainer)
        binding.originBody.setTextColor(onContainer)
        binding.originBody.text = assessment.detail
        binding.originStats.text = InputOriginClassifier.summarize(
            typedCount = snapshot.typedCount,
            pastedCount = snapshot.pastedCount,
            draggedCount = snapshot.draggedCount,
            unknownCount = snapshot.unknownCount
        )
        binding.btnClearInput.isEnabled = !binding.inputOrigin.text.isNullOrEmpty()

        binding.originList.removeAllViews()
        val timeRow = UiKit.addStatusRow(binding.originList, "最近一次内容变化")
        UiKit.renderStatusRow(
            timeRow,
            if (snapshot.lastChangeAt > 0L) {
                TimeFormat.time(snapshot.lastChangeAt) + " · " + snapshot.origin.label
            } else {
                "尚无变化"
            },
            if (snapshot.lastChangeAt > 0L) assessment.level else RiskLevel.UNKNOWN
        )
        val lengthRow = UiKit.addStatusRow(binding.originList, "本次插入长度 / 当前内容长度")
        UiKit.renderStatusRow(
            lengthRow,
            snapshot.lastInsertedLength.toString() + " 个字符 / " + snapshot.currentLength + " 个字符" +
                "（长度只作为补充信息，不作为判定依据）",
            RiskLevel.STATUS
        )
        val pasteRow = UiKit.addStatusRow(binding.originList, "当前内容是否包含粘贴片段")
        UiKit.renderStatusRow(
            pasteRow,
            if (snapshot.containsPasteNow) {
                "是：当前文本中仍有被标记为粘贴插入的片段（基于文本中的标记，而非历史推断）"
            } else {
                "否：当前文本中没有粘贴片段标记"
            },
            if (snapshot.containsPasteNow) RiskLevel.NOTICE else RiskLevel.STATUS
        )
        val pasteCountRow = UiKit.addStatusRow(binding.originList, "粘贴次数")
        UiKit.renderStatusRow(
            pasteCountRow,
            snapshot.pastedCount.toString() + " 次（只统计系统粘贴通道）",
            if (snapshot.pastedCount > 0) RiskLevel.NOTICE else RiskLevel.NORMAL
        )
        val unknownRow = UiKit.addStatusRow(binding.originList, "来源未知的变化次数")
        UiKit.renderStatusRow(
            unknownRow,
            snapshot.unknownCount.toString() + " 次（自动填充 / 拖拽之外的非输入法写入，" +
                "本应用不会把它们判定为粘贴）",
            if (snapshot.unknownCount > 0) RiskLevel.UNKNOWN else RiskLevel.STATUS
        )
    }

    private fun renderPasswordWarning() {
        val ime = MonitorRepository.state.value.ime
        val passwordFocused = binding.inputPassword.hasFocus()
        if (!passwordFocused) {
            binding.passwordWarning.visibility = View.GONE
            return
        }
        val thirdParty = ime.defaultImeIsSystem == false
        val level = if (thirdParty) RiskLevel.NOTICE else if (ime.readable) RiskLevel.NORMAL else RiskLevel.UNKNOWN
        UiKit.applyLevelCard(binding.passwordWarning, level, radiusDp = 12f, strokeDp = 1f)
        binding.passwordWarning.setTextColor(RiskConfig.onContainerColor(this, level))
        binding.passwordWarning.visibility = View.VISIBLE
        binding.passwordWarning.text = if (thirdParty) {
            "当前密码输入框已获得焦点，而系统默认输入法「" + ime.defaultImeLabel + "」不是系统预装应用。" +
                "输入法在系统设计上可以读取你键入的内容，本应用无法检测它是否记录或上传。" +
                "如需输入真实密码，请先在系统设置中切换到可信输入法。"
        } else {
            "当前密码输入框已获得焦点，系统默认输入法为「" + ime.defaultImeLabel + "」。" +
                "即使输入法来自系统，本应用也无法验证它是否记录输入内容。"
        }
    }

    private fun openImeSettings() {
        try {
            startActivity(Intent(Settings.ACTION_INPUT_METHOD_SETTINGS))
        } catch (t: ActivityNotFoundException) {
            MaterialAlertDialogBuilder(this)
                .setTitle("无法打开系统输入法设置")
                .setMessage("当前系统没有提供「语言和输入法」设置入口。")
                .setPositiveButton(R.string.action_ok, null)
                .show()
        }
    }

    private fun writeClipTest(sensitive: Boolean) {
        val ok = MonitorRepository.writeClipboardTest(sensitive)
        MaterialAlertDialogBuilder(this)
            .setTitle(if (ok) "已写入测试内容" else "写入失败")
            .setMessage(
                if (ok) {
                    "已向系统剪切板写入" + (if (sensitive) "一条被标记为敏感的" else "一条普通的") +
                        "测试内容，用于验证剪切板变化检测链路。" +
                        "如果检测正常，本页会立即出现一条对应的事件记录（来源标记为「本应用」）。" +
                        "\n\n注意：Android 10 及以上，只有应用处于焦点时才能写入剪切板。"
                } else {
                    "写入剪切板失败。可能原因：应用当前不在焦点，或系统限制了剪切板访问。"
                }
            )
            .setPositiveButton(R.string.action_ok, null)
            .show()
    }
}
