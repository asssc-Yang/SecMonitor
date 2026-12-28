package com.dsh.secmonitor.ui

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.dsh.secmonitor.R
import com.dsh.secmonitor.core.ActiveWarning
import com.dsh.secmonitor.core.CapabilityDetector
import com.dsh.secmonitor.core.CapabilityStatus
import com.dsh.secmonitor.core.FocusState
import com.dsh.secmonitor.core.MonitorState
import com.dsh.secmonitor.core.ObscurationStatus
import com.dsh.secmonitor.core.OverallStatus
import com.dsh.secmonitor.core.RiskConfig
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.SecurityEvent
import com.dsh.secmonitor.core.TimeFormat
import com.dsh.secmonitor.databinding.ActivityMainBinding
import com.dsh.secmonitor.databinding.ItemEventBinding
import com.dsh.secmonitor.databinding.ItemStatusRowBinding
import com.dsh.secmonitor.state.MonitorRepository
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.launch

/**
 * 主页：全局安全状态面板。
 *
 * 界面元素对应需求：
 * 1. 顶部全局安全状态栏（大号颜色区块 + 文字 + 图标）；
 * 2. 当前风险状态卡片（类型 / 时间 / 当前检测状态 / 原因 / 措施）；
 * 3. 风险发生时的醒目警告横幅（含确认与暂时隐藏按钮）；
 * 4. 关键检测项的实时状态列表（颜色 + 文字标签，不依赖颜色单独传递信息）；
 * 5. 截图防护开关；
 * 6. 风险事件记录入口与最近事件；
 * 7. 系统版本与检测能力说明。
 */
class MainActivity : BaseMonitoredActivity() {

    private lateinit var binding: ActivityMainBinding
    private val handler = Handler(Looper.getMainLooper())

    private var foregroundRow: ItemStatusRowBinding? = null
    private var resumedRow: ItemStatusRowBinding? = null
    private var focusRow: ItemStatusRowBinding? = null
    private var touchRow: ItemStatusRowBinding? = null
    private var guardRow: ItemStatusRowBinding? = null
    private var captureRow: ItemStatusRowBinding? = null
    private var overlayRow: ItemStatusRowBinding? = null
    private var shareRow: ItemStatusRowBinding? = null
    private var recordingRow: ItemStatusRowBinding? = null
    private var imeRow: ItemStatusRowBinding? = null
    private var clipboardRow: ItemStatusRowBinding? = null
    private var inputOriginRow: ItemStatusRowBinding? = null
    private var rootRow: ItemStatusRowBinding? = null
    private var envRow: ItemStatusRowBinding? = null
    private var accessibilityRow: ItemStatusRowBinding? = null
    private var windowModeRow: ItemStatusRowBinding? = null

    private val ticker = object : Runnable {
        override fun run() {
            MonitorRepository.tick()
            handler.postDelayed(this, TICK_INTERVAL_MS)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupStatusRows()
        setupActions()
        observeState()
    }

    override fun onResume() {
        super.onResume()
        handler.removeCallbacks(ticker)
        handler.post(ticker)
    }

    override fun onPause() {
        handler.removeCallbacks(ticker)
        super.onPause()
    }

    // ---------------------------------------------------------------------

    private fun setupStatusRows() {
        foregroundRow = UiKit.addStatusRow(binding.statusList, "应用前台状态")
        resumedRow = UiKit.addStatusRow(binding.statusList, "当前 Activity 状态")
        focusRow = UiKit.addStatusRow(binding.statusList, "窗口焦点")
        touchRow = UiKit.addStatusRow(binding.statusList, "最近一次触摸遮挡检测")
        guardRow = UiKit.addStatusRow(binding.statusList, "截图防护（FLAG_SECURE）")
        captureRow = UiKit.addStatusRow(binding.statusList, "系统截图事件检测")
        overlayRow = UiKit.addStatusRow(binding.statusList, "其他应用悬浮窗枚举")
        shareRow = UiKit.addStatusRow(binding.statusList, "屏幕共享 / 投屏")
        recordingRow = UiKit.addStatusRow(binding.statusList, "系统录制状态回调")
        imeRow = UiKit.addStatusRow(binding.statusList, "当前输入法")
        clipboardRow = UiKit.addStatusRow(binding.statusList, "剪切板")
        inputOriginRow = UiKit.addStatusRow(binding.statusList, "输入来源（键入 / 粘贴）")
        rootRow = UiKit.addStatusRow(binding.statusList, "Root / 设备完整性")
        envRow = UiKit.addStatusRow(binding.statusList, "虚拟化环境（虚拟机 / 模拟器）")
        accessibilityRow = UiKit.addStatusRow(binding.statusList, "无障碍服务")
        windowModeRow = UiKit.addStatusRow(binding.statusList, "窗口模式 / 会话离屏")
    }

    private fun setupActions() {
        binding.switchGuard.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked != MonitorRepository.state.value.guardEnabled) {
                MonitorRepository.setGuardEnabled(isChecked)
            }
        }
        binding.btnHistory.setOnClickListener {
            startActivity(Intent(this, EventHistoryActivity::class.java))
        }
        binding.btnClearHistory.setOnClickListener { confirmClearHistory() }
        binding.btnCapabilities.setOnClickListener {
            startActivity(Intent(this, CapabilitiesActivity::class.java))
        }
        binding.btnTouchProbe.setOnClickListener {
            startActivity(Intent(this, TouchProbeActivity::class.java))
        }
        binding.btnProtected.setOnClickListener {
            startActivity(Intent(this, ProtectedContentActivity::class.java))
        }
        binding.btnPrivacy.setOnClickListener {
            startActivity(Intent(this, PrivacyMonitorActivity::class.java))
        }
        binding.btnRoot.setOnClickListener {
            startActivity(Intent(this, RootCheckActivity::class.java))
        }
        binding.btnIdentity.setOnClickListener {
            startActivity(Intent(this, IdentityActivity::class.java))
        }
        binding.identitySummary.text = "当前包名：" + packageName + " · 版本 " + appVersionName() +
            " · 签名与本应用身份相关数据可在详情页查看"
    }

    private fun observeState() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { MonitorRepository.overall.collect { renderAll() } }
                launch { MonitorRepository.state.collect { renderAll() } }
                launch { MonitorRepository.warnings.collect { renderAll() } }
                launch { MonitorRepository.hiddenWarnings.collect { renderAll() } }
                launch { MonitorRepository.events.collect { renderAll() } }
            }
        }
    }

    // ---------------------------------------------------------------------

    private fun renderAll() {
        if (!::binding.isInitialized) return
        val state = MonitorRepository.state.value
        val overall = MonitorRepository.overall.value
        val warnings = MonitorRepository.warnings.value
        val hidden = MonitorRepository.hiddenWarnings.value
        val events = MonitorRepository.events.value
        val now = System.currentTimeMillis()

        renderHeader(overall)
        renderBanner(warnings, hidden, now)
        renderRiskCard(overall, hidden, now)
        renderStatusRows(state)
        renderGuard(state)
        renderEvents(events)
        renderCapability()
    }

    private fun renderHeader(overall: OverallStatus) {
        UiKit.applySolid(binding.statusHeader, overall.level)
        binding.statusIcon.setColorFilter(RiskConfig.onAccentColor(this))
        binding.statusIcon.setImageResource(RiskConfig.iconRes(overall.level))
        binding.statusTitle.text = overall.title
        binding.statusTitle.setTextColor(RiskConfig.onAccentColor(this))
        binding.statusDetail.text = overall.detail
        binding.statusDetail.setTextColor(RiskConfig.onAccentVariantColor(this))
        val meta = "等级：" + overall.level.label + " · 范围：" + overall.scope.label +
            " · 更新于 " + TimeFormat.time(overall.updatedAt)
        binding.statusMeta.text = meta
        binding.statusMeta.setTextColor(RiskConfig.onAccentVariantColor(this))
    }

    private fun renderBanner(warnings: List<ActiveWarning>, hidden: Map<String, Long>, now: Long) {
        val visible = warnings.filter { !isHidden(it.key, hidden, now) }.maxByOrNull { it.level.severity }
        if (visible == null) {
            binding.warningBanner.visibility = View.GONE
        } else {
            binding.warningBanner.visibility = View.VISIBLE
            UiKit.applyLevelCard(binding.warningBanner, visible.level)
            binding.bannerIcon.setImageResource(RiskConfig.iconRes(visible.level))
            binding.bannerIcon.setColorFilter(RiskConfig.accentColor(this, visible.level))
            binding.bannerTitle.text = visible.title
            binding.bannerTitle.setTextColor(RiskConfig.onContainerColor(this, visible.level))
            binding.bannerReason.text = visible.reason
            binding.bannerReason.setTextColor(RiskConfig.onContainerColor(this, visible.level))
            binding.bannerMeasure.text = "可采取的措施：" + visible.measure
            binding.bannerMeasure.setTextColor(RiskConfig.onContainerColor(this, visible.level))
            val metaBuilder = StringBuilder()
            metaBuilder.append("发生时间：").append(TimeFormat.full(visible.raisedAt))
            metaBuilder.append(" · 风险等级：").append(visible.level.label)
            metaBuilder.append(" · 检测范围：").append(visible.scope.label)
            if (visible.blocked) {
                metaBuilder.append(" · 已执行拦截")
            }
            binding.bannerMeta.text = metaBuilder.toString()
            binding.bannerMeta.setTextColor(RiskConfig.onContainerColor(this, visible.level))
            binding.btnAcknowledge.setOnClickListener {
                MonitorRepository.acknowledgeWarning(visible.key)
            }
            binding.btnHideWarning.setOnClickListener {
                MonitorRepository.hideWarning(visible.key)
            }
        }

        val hiddenWarnings = warnings.filter { isHidden(it.key, hidden, now) }
        if (hiddenWarnings.isEmpty()) {
            binding.hiddenWarningStrip.visibility = View.GONE
        } else {
            val top = hiddenWarnings.maxByOrNull { it.level.severity }!!
            val remainingMs = (hidden[top.key] ?: now) - now
            val remainingMin = (remainingMs / 60000L).coerceAtLeast(0L)
            binding.hiddenWarningStrip.visibility = View.VISIBLE
            binding.hiddenWarningStrip.text = "已暂时隐藏 " + hiddenWarnings.size + " 条警告（风险并未解除，" +
                remainingMin + " 分钟后自动恢复显示）：" + top.title + " · 点击恢复显示"
            binding.hiddenWarningStrip.setTextColor(RiskConfig.onContainerColor(this, top.level))
            binding.hiddenWarningStrip.setOnClickListener {
                MonitorRepository.restoreWarning(top.key)
            }
        }
    }

    private fun isHidden(key: String, hidden: Map<String, Long>, now: Long): Boolean {
        val until = hidden[key] ?: return false
        return until > now
    }

    private fun renderRiskCard(overall: OverallStatus, hidden: Map<String, Long>, now: Long) {
        UiKit.applyLevelCard(binding.riskCard, overall.level)
        val onContainer = RiskConfig.onContainerColor(this, overall.level)

        binding.riskTypeLabel.setTextColor(onContainer)
        binding.riskTimeValue.setTextColor(onContainer)
        binding.riskStateValue.setTextColor(onContainer)
        binding.riskReasonValue.setTextColor(onContainer)
        binding.riskMeasureValue.setTextColor(onContainer)
        binding.riskTypeValue.setTextColor(onContainer)

        binding.riskTypeValue.text = overall.title
        binding.riskTimeValue.text = TimeFormat.full(overall.updatedAt)
        binding.riskStateValue.text = if (overall.hiddenByUser) {
            overall.level.label + " · 警告已被用户暂时隐藏（风险未解除） · " + overall.scope.label
        } else {
            overall.level.label + " · " + overall.scope.label
        }
        binding.riskReasonValue.text = overall.reason
        binding.riskMeasureValue.text = overall.measure
    }

    private fun renderStatusRows(state: MonitorState) {
        foregroundRow?.let { row ->
            val inForeground = state.isInForeground
            val value = if (inForeground) {
                val page = state.visibleActivity ?: "未知页面"
                "前台可见 · 当前页面：" + page
            } else {
                "应用不在前台（检测暂停，状态变化而非悬浮窗风险）"
            }
            UiKit.renderStatusRow(row, value, if (inForeground) RiskLevel.NORMAL else RiskLevel.STATUS)
        }

        resumedRow?.let { row ->
            val resumed = state.activityResumed
            val value = if (resumed) {
                "已处于 Resumed 状态（" + (state.resumedActivity ?: "未知") + "）"
            } else {
                "未处于 Resumed 状态"
            }
            UiKit.renderStatusRow(row, value, if (resumed) RiskLevel.NORMAL else RiskLevel.UNKNOWN)
        }

        focusRow?.let { row ->
            when (state.focusState) {
                FocusState.FOCUSED -> UiKit.renderStatusRow(row, "当前窗口已获得焦点", RiskLevel.NORMAL)
                FocusState.UNFOCUSED -> UiKit.renderStatusRow(
                    row,
                    "当前窗口已失去焦点（系统弹窗 / 输入法 / 多窗口 / 切换应用都会导致焦点变化，不能据此确认存在悬浮窗）",
                    RiskLevel.NOTICE
                )
                FocusState.UNKNOWN -> UiKit.renderStatusRow(
                    row,
                    "尚未确认（等待 onWindowFocusChanged 回调，不做推测）",
                    RiskLevel.UNKNOWN
                )
            }
        }

        touchRow?.let { row ->
            val touch = state.touch
            val value = if (touch.status == ObscurationStatus.NO_EVENT) {
                touch.status.label + "（遮挡检测只在触摸事件发生时进行，未发生触摸时无法给出结论）"
            } else {
                touch.status.label + " · " + TimeFormat.time(touch.timestamp) +
                    " · " + touch.actionLabel + " · flags=0x" + Integer.toHexString(touch.flags) +
                    " · 来源：" + touch.activity
            }
            UiKit.renderStatusRow(row, value, touch.status.level)
        }

        guardRow?.let { row ->
            if (state.guardEnabled) {
                UiKit.renderStatusRow(
                    row,
                    "截图防护已开启（当前窗口已应用 FLAG_SECURE，无法阻止外部相机拍摄屏幕）",
                    RiskLevel.GUARDED
                )
            } else {
                UiKit.renderStatusRow(
                    row,
                    "截图防护未开启（系统截图、录屏与最近任务预览不会受阻）",
                    RiskLevel.STATUS
                )
            }
        }

        captureRow?.let { row ->
            when {
                !state.captureDetectorSupported -> UiKit.renderStatusRow(
                    row,
                    "不支持官方截图事件检测（需要 Android 14 / API 34 及以上，当前 API " + Build.VERSION.SDK_INT + "）",
                    RiskLevel.CAPABILITY
                )
                state.captureDetectorRegistered -> UiKit.renderStatusRow(
                    row,
                    "回调已注册 · 已检测到 " + state.captureCount + " 次截图事件" +
                        (if (state.lastCaptureAt > 0L) "（最近 " + TimeFormat.time(state.lastCaptureAt) + "）" else ""),
                    RiskLevel.NORMAL
                )
                else -> UiKit.renderStatusRow(
                    row,
                    state.captureDetectorNote.ifEmpty { "检测回调未注册" },
                    RiskLevel.NOTICE
                )
            }
        }

        overlayRow?.let { row ->
            UiKit.renderStatusRow(
                row,
                "无法确认：普通应用权限下无法持续、完整地枚举其他应用的悬浮窗（本应用不申请 SYSTEM_ALERT_WINDOW / USAGE_STATS / 无障碍）",
                RiskLevel.UNKNOWN
            )
        }

        shareRow?.let { row ->
            val share = state.displayShare
            val assessment = com.dsh.secmonitor.core.DisplayShareClassifier.assess(
                sdkInt = Build.VERSION.SDK_INT,
                displayCount = share.displayCount,
                extraDisplays = share.extraDisplays,
                screenRecording = share.screenRecording,
                recordingApiAvailable = share.recordingApiAvailable
            )
            val value = if (!share.displayScanOk) {
                "无法扫描显示设备"
            } else {
                "有效显示设备 " + share.displayCount + " 个" +
                    if (share.hasExtraDisplay) "（含额外显示：见隐私检测页）" else "（仅默认显示）"
            }
            UiKit.renderStatusRow(row, assessment.title + " · " + value, assessment.level)
        }

        recordingRow?.let { row ->
            val share = state.displayShare
            when {
                !share.recordingApiAvailable -> UiKit.renderStatusRow(
                    row,
                    "不支持（需要 Android 15 / API 35 及以上，当前 API " + Build.VERSION.SDK_INT + "）",
                    RiskLevel.CAPABILITY
                )
                share.screenRecording == true -> UiKit.renderStatusRow(
                    row,
                    "系统报告：本应用所在屏幕正在被录制或共享",
                    RiskLevel.EVENT
                )
                share.screenRecording == false -> UiKit.renderStatusRow(
                    row,
                    "系统报告：当前没有录制或共享本屏幕",
                    RiskLevel.NORMAL
                )
                else -> UiKit.renderStatusRow(row, "已注册回调，尚未收到状态上报", RiskLevel.UNKNOWN)
            }
        }

        imeRow?.let { row ->
            val ime = state.ime
            val assessment = com.dsh.secmonitor.core.ImeClassifier.assess(
                packageName = ime.defaultImePackage,
                isSystemApp = ime.defaultImeIsSystem,
                enabledCount = ime.enabledImeCount
            )
            val value = if (!ime.readable) {
                "无法读取输入法信息"
            } else {
                ime.defaultImeLabel + " · " +
                    when (ime.defaultImeIsSystem) {
                        true -> "系统预装"
                        false -> "第三方（非系统预装）"
                        null -> "来源无法确认"
                    } +
                    " · 面板" + ime.visibility.label + " · 已启用 " + ime.enabledImeCount + " 个"
            }
            UiKit.renderStatusRow(row, value, if (ime.readable) assessment.level else RiskLevel.UNKNOWN)
        }

        clipboardRow?.let { row ->
            val clipboard = state.clipboard
            if (clipboard.changeCount == 0) {
                UiKit.renderStatusRow(
                    row,
                    "前台期间尚未观察到剪切板变化（本应用不读取剪切板内容）",
                    RiskLevel.UNKNOWN
                )
            } else {
                val assessment = com.dsh.secmonitor.core.ClipboardClassifier.assess(
                    mimeTypes = clipboard.mimeTypes,
                    sensitive = clipboard.sensitive,
                    fromSelf = clipboard.fromSelf,
                    descriptionReadable = clipboard.descriptionReadable
                )
                UiKit.renderStatusRow(
                    row,
                    assessment.headline + " · " + TimeFormat.time(clipboard.lastChangedAt) +
                        " · 累计 " + clipboard.changeCount + " 次",
                    assessment.level
                )
            }
        }

        inputOriginRow?.let { row ->
            val input = state.inputOrigin
            val assessment = com.dsh.secmonitor.core.InputOriginClassifier.assess(
                origin = input.origin,
                insertedLength = input.lastInsertedLength
            )
            val value = if (input.lastChangeAt == 0L) {
                "尚无输入（在隐私检测页的输入框中键入或粘贴即可实时反映到这里）"
            } else {
                assessment.title + " · " + TimeFormat.time(input.lastChangeAt) +
                    " · 粘贴 " + input.pastedCount + " 次 / 键入 " + input.typedCount + " 次" +
                    (if (input.containsPasteNow) " · 当前内容含粘贴片段" else "")
            }
            UiKit.renderStatusRow(row, value, if (input.lastChangeAt == 0L) RiskLevel.UNKNOWN else assessment.level)
        }

        rootRow?.let { row ->
            val rootState = state.root
            val modeTag = if (rootState.enhancedMode) "增强模式" else "标准模式"
            val value = when {
                rootState.checking && rootState.results.isEmpty() -> "正在检测…"
                rootState.lastCheckAt == 0L -> "尚未执行 root 检测（进入 Root 检测页可立即检测）"
                else -> rootState.title + " · " + modeTag + " · 强证据 " + rootState.strongHits + " 项 / 无法检查 " +
                    rootState.unavailable + " 项 · " + TimeFormat.time(rootState.lastCheckAt)
            }
            UiKit.renderStatusRow(row, value, rootState.level)
        }

        accessibilityRow?.let { row ->
            val behavior = state.deviceBehavior
            val assessment = com.dsh.secmonitor.core.DeviceBehaviorClassifier.assessAccessibility(behavior.accessibility)
            val value = when {
                !behavior.accessibility.readable -> assessment.title
                behavior.accessibility.enabledCount == 0 -> "未启用任何无障碍服务（正常）"
                else -> behavior.accessibility.enabledCount.toString() + " 个已启用：" +
                    behavior.accessibility.serviceLabels.take(3).joinToString("；")
            }
            UiKit.renderStatusRow(row, value, assessment.level)
        }

        windowModeRow?.let { row ->
            val behavior = state.deviceBehavior
            val windowAssessment = com.dsh.secmonitor.core.DeviceBehaviorClassifier.assessWindow(behavior.windowMode)
            val sessionAssessment = com.dsh.secmonitor.core.DeviceBehaviorClassifier.assessSession(
                behavior.session, System.currentTimeMillis()
            )
            val level = if (windowAssessment.level.severity >= sessionAssessment.level.severity) {
                windowAssessment.level
            } else {
                sessionAssessment.level
            }
            UiKit.renderStatusRow(row, windowAssessment.title + " · " + sessionAssessment.title, level)
        }

        envRow?.let { row ->
            val env = state.environment
            val modeTag = if (env.enhancedMode) "增强模式" else "标准模式"
            val value = if (env.lastCheckAt == 0L) {
                "尚未检测（进入设备完整性页可立即检测）"
            } else {
                env.title + " · " + modeTag + " · 强证据 " + env.strongHits + " 项 / 无法检查 " +
                    env.unavailable + " 项 · " + TimeFormat.time(env.lastCheckAt)
            }
            UiKit.renderStatusRow(row, value, if (env.lastCheckAt == 0L) RiskLevel.UNKNOWN else env.level)
        }
    }

    private fun renderGuard(state: MonitorState) {
        if (binding.switchGuard.isChecked != state.guardEnabled) {
            binding.switchGuard.isChecked = state.guardEnabled
        }
        if (state.guardEnabled) {
            binding.guardStateText.text = "截图防护已开启"
            binding.guardStateText.setTextColor(RiskConfig.accentColor(this, RiskLevel.GUARDED))
        } else {
            binding.guardStateText.text = "截图防护未开启"
            binding.guardStateText.setTextColor(RiskConfig.accentColor(this, RiskLevel.STATUS))
        }
    }

    private fun renderEvents(events: List<SecurityEvent>) {
        val summary = StringBuilder()
        summary.append("共 ").append(events.size).append(" 条本地记录")
        val latest = events.lastOrNull()
        if (latest != null) {
            summary.append(" · 最近：").append(latest.category.displayName)
                .append("（").append(TimeFormat.short(latest.timestamp)).append("）")
        }
        binding.eventCountText.text = summary.toString()

        binding.recentEvents.removeAllViews()
        val recent = events.takeLast(3).reversed()
        if (recent.isEmpty()) {
            binding.recentEvents.visibility = View.GONE
        } else {
            binding.recentEvents.visibility = View.VISIBLE
            recent.forEach { event ->
                val item = ItemEventBinding.inflate(layoutInflater, binding.recentEvents, false)
                bindEvent(item, event)
                binding.recentEvents.addView(item.root)
            }
        }
    }

    private fun bindEvent(item: ItemEventBinding, event: SecurityEvent) {
        item.eventCategory.text = event.category.displayName
        UiKit.applyPill(item.eventLevel, event.level, event.level.label)
        item.eventTime.text = TimeFormat.full(event.timestamp)
        item.eventResult.text = event.result
        item.eventMeta.text = "是否拦截：" + (if (event.blocked) "是" else "否") +
            " · 来源：" + event.source +
            " · " + (if (event.acknowledged) "已确认" else "未确认")
        item.eventDescription.text = event.description
        item.root.setOnClickListener { EventDetailDialog.show(this, event) }
    }

    private fun renderCapability() {
        val capabilities = CapabilityDetector.detect(Build.VERSION.SDK_INT)
        val capture = capabilities.firstOrNull { it.id == CapabilityDetector.ID_CAPTURE_CALLBACK }
        val overlay = capabilities.firstOrNull { it.id == CapabilityDetector.ID_OVERLAY_ENUM }
        val text = StringBuilder()
        text.append("Android ").append(Build.VERSION.RELEASE)
            .append("（API ").append(Build.VERSION.SDK_INT).append("）")
            .append(" · 前台/焦点/触摸遮挡检测：可用")
            .append(" · 官方截图事件检测：")
            .append(if (capture?.status == CapabilityStatus.SUPPORTED || capture?.status == CapabilityStatus.LIMITED) "可用（有限制）" else "不支持")
            .append(" · 悬浮窗枚举：受限")
            .append(" · 录制状态检测：")
            .append(if (Build.VERSION.SDK_INT >= 35) "可用" else "不支持")
            .append(" · 输入法/剪切板：有限可用")
        binding.capabilitySummary.text = text.toString()
        binding.capabilitySummary.setTextColor(RiskConfig.onContainerColor(this, RiskLevel.UNKNOWN))
        binding.footerText.text = getString(R.string.local_only_note) + "\n应用版本 " + appVersionName() +
            " · 悬浮窗枚举能力：" + (overlay?.status?.label ?: "受限")
    }

    private fun appVersionName(): String = try {
        packageManager.getPackageInfo(packageName, 0).versionName ?: "1.0.0"
    } catch (t: Throwable) {
        "1.0.0"
    }

    private fun confirmClearHistory() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.history_clear_confirm_title)
            .setMessage(R.string.history_clear_confirm_message)
            .setNegativeButton(R.string.action_cancel, null)
            .setPositiveButton(R.string.action_clear_history) { _, _ ->
                MonitorRepository.clearHistory()
            }
            .show()
    }

    companion object {
        private const val TICK_INTERVAL_MS = 3000L
    }
}
