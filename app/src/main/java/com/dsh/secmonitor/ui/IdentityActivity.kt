package com.dsh.secmonitor.ui

import android.os.Bundle
import androidx.lifecycle.lifecycleScope
import com.dsh.secmonitor.R
import com.dsh.secmonitor.core.AppIdentitySnapshot
import com.dsh.secmonitor.core.IdentityGenerator
import com.dsh.secmonitor.core.IdentityPlan
import com.dsh.secmonitor.core.RiskConfig
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.TimeFormat
import com.dsh.secmonitor.databinding.ActivityIdentityBinding
import com.dsh.secmonitor.monitor.AppIdentityReader
import com.dsh.secmonitor.state.IdentityPlanStore
import com.dsh.secmonitor.state.MonitorRepository
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.random.Random

/**
 * 应用身份（安装数据）页面。
 *
 * **诚实性说明**：运行中的进程无法修改自己的包名与签名（它们在构建时固化进 APK）。
 * 因此本页只做两件事：
 * 1. 如实展示当前的安装数据（包名 / 版本 / 签名指纹 / 安装来源 / UID 等，全部来自 PackageManager）；
 * 2. 生成并校验一个**身份轮换方案**，把可直接执行的构建与签名命令准备好并复制到剪切板。
 * 方案的真正生效由 Gradle（读取 identity.properties）与签名步骤完成，需要重新构建并安装。
 */
class IdentityActivity : BaseMonitoredActivity() {

    private lateinit var binding: ActivityIdentityBinding
    private lateinit var planStore: IdentityPlanStore
    private var current: AppIdentitySnapshot = AppIdentitySnapshot()
    private var plan: IdentityPlan = IdentityPlan()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityIdentityBinding.inflate(layoutInflater)
        setContentView(binding.root)

        planStore = IdentityPlanStore(this)
        plan = planStore.load()

        binding.toolbar.setNavigationOnClickListener { finish() }
        binding.btnReloadIdentity.setOnClickListener { loadCurrentIdentity() }
        binding.btnGenerateIdentity.setOnClickListener { generateRandomPlan() }
        binding.btnSaveIdentity.setOnClickListener { saveCustomPlan() }
        binding.btnClearIdentity.setOnClickListener { clearPlan() }
        binding.btnCopyIdentity.setOnClickListener { copyPlanAndCommands() }

        render()
        loadCurrentIdentity()
    }

    // ---------------------------------------------------------------------

    private fun loadCurrentIdentity() {
        lifecycleScope.launch {
            val snapshot = withContext(Dispatchers.IO) {
                try {
                    AppIdentityReader(this@IdentityActivity).read()
                } catch (t: Throwable) {
                    AppIdentitySnapshot(packageName = packageName, readable = false, note = "读取失败：" + t.javaClass.simpleName)
                }
            }
            current = snapshot
            render()
        }
    }

    private fun generateRandomPlan() {
        val random = Random(System.currentTimeMillis())
        val packageName = IdentityGenerator.randomPackageName(random)
        val suffix = packageName.removePrefix(IdentityGenerator.DEFAULT_BASE_PACKAGE).trimStart('.')
        plan = IdentityPlan(
            packageName = packageName,
            basePackage = IdentityGenerator.DEFAULT_BASE_PACKAGE,
            suffix = suffix,
            keyAlias = IdentityGenerator.randomAlias(random),
            keyPassword = IdentityGenerator.randomPassword(random),
            keystoreFile = "keystore\\identity-" + suffix + ".jks",
            generatedAt = System.currentTimeMillis()
        )
        binding.inputPackageName.setText(packageName)
        render()
    }

    private fun saveCustomPlan() {
        val input = binding.inputPackageName.text?.toString().orEmpty().trim()
        val validation = IdentityGenerator.validatePackageName(input)
        if (!validation.valid) {
            MaterialAlertDialogBuilder(this)
                .setTitle("包名不合法")
                .setMessage(validation.message)
                .setPositiveButton(R.string.action_ok, null)
                .show()
            return
        }
        val base = IdentityGenerator.DEFAULT_BASE_PACKAGE
        plan = IdentityPlan(
            packageName = input,
            basePackage = base,
            suffix = if (input.startsWith(base + ".")) input.removePrefix(base).trimStart('.') else "",
            keyAlias = IdentityGenerator.randomAlias(Random(System.currentTimeMillis())),
            keyPassword = IdentityGenerator.randomPassword(Random(System.currentTimeMillis() + 17)),
            keystoreFile = "keystore\\identity-" + System.currentTimeMillis() + ".jks",
            generatedAt = System.currentTimeMillis()
        )
        planStore.save(plan)
        render()
        MaterialAlertDialogBuilder(this)
            .setTitle("方案已保存")
            .setMessage("已保存到本应用私有存储。\n\n注意：这只是一份方案，" +
                "当前运行中的进程包名不会改变。要真正生效，请在电脑上执行「复制方案与命令」得到的那几条命令，重新构建并安装。")
            .setPositiveButton(R.string.action_ok, null)
            .show()
    }

    private fun clearPlan() {
        plan = IdentityPlan()
        planStore.clear()
        binding.inputPackageName.setText("")
        render()
    }

    private fun copyPlanAndCommands() {
        if (plan.isEmpty) {
            MaterialAlertDialogBuilder(this)
                .setTitle("还没有方案")
                .setMessage("请先点击「生成随机身份」或输入自定义包名并保存。")
                .setPositiveButton(R.string.action_ok, null)
                .show()
            return
        }
        val ok = MonitorRepository.copyToClipboard("SecMonitor 身份方案", buildCommands())
        MaterialAlertDialogBuilder(this)
            .setTitle(if (ok) "已复制到剪切板" else "复制失败")
            .setMessage(
                if (ok) {
                    "已把身份方案与构建命令复制到剪切板（会被本应用的剪切板检测标记为「本应用写入」，不是外部修改）。\n\n" +
                        "把这些内容贴到电脑上执行即可。"
                } else {
                    "写入剪切板失败，可能是系统限制了剪切板访问。"
                }
            )
            .setPositiveButton(R.string.action_ok, null)
            .show()
    }

    private fun buildCommands(): String {
        val builder = StringBuilder()
        builder.append("# SecMonitor 身份轮换方案（生成于 ")
            .append(TimeFormat.full(plan.generatedAt)).append("）\n")
        builder.append("# 当前包名：").append(current.packageName).append('\n')
        builder.append("# 目标包名：").append(plan.packageName).append('\n')
        builder.append("# 签名别名：").append(plan.keyAlias).append('\n')
        builder.append("# 别名口令：").append(plan.keyPassword).append('\n')
        builder.append('\n')
        builder.append("# 方式一（推荐）：用脚本一步完成\n")
        builder.append("powershell -ExecutionPolicy Bypass -File .\\tools\\rotate-identity.ps1 -Mode custom -PackageName ")
            .append(plan.packageName).append(" -NewKeystore\n")
        builder.append('\n')
        builder.append("# 方式二：手工三步\n")
        builder.append("# 1) 在项目根目录创建 identity.properties，内容：\n")
        builder.append("applicationId=").append(plan.packageName).append('\n')
        builder.append("# 2) 可选：生成新的签名密钥\n")
        builder.append("keytool -genkeypair -keystore ").append(plan.keystoreFile)
            .append(" -storepass ").append(plan.keyPassword)
            .append(" -keypass ").append(plan.keyPassword)
            .append(" -alias ").append(plan.keyAlias)
            .append(" -keyalg RSA -keysize 2048 -validity 10000 -dname \"CN=Identity ")
            .append(plan.suffix).append("\"\n")
        builder.append("# 3) 重新构建并安装（不同包名可与旧版共存）\n")
        builder.append(".\\gradlew.bat assembleDebug\n")
        builder.append("adb install -r app\\build\\outputs\\apk\\debug\\app-debug.apk\n")
        return builder.toString()
    }

    private fun render() {
        if (!::binding.isInitialized) return
        UiKit.applyLevelCard(binding.identityCard, if (current.readable) RiskLevel.GUARDED else RiskLevel.UNKNOWN)
        val onContainer = RiskConfig.onContainerColor(this, if (current.readable) RiskLevel.GUARDED else RiskLevel.UNKNOWN)
        binding.idTitle.setTextColor(onContainer)
        binding.idBody.setTextColor(onContainer)
        binding.idTitle.text = if (current.readable) "当前身份（真实数据）" else "无法读取当前身份"
        binding.idBody.text = if (current.readable) {
            current.note
        } else {
            current.note
        }

        binding.currentIdentityList.removeAllViews()
        if (!current.readable) {
            val row = UiKit.addStatusRow(binding.currentIdentityList, "包信息")
            UiKit.renderStatusRow(row, "读取失败", RiskLevel.UNKNOWN)
        } else {
            addRow("包名（applicationId）", current.packageName)
            addRow("版本", current.versionName + "（versionCode " + current.versionCode + "）")
            addRow("签名 SHA-256", if (current.signatureSha256.isEmpty()) "无法读取" else current.signatureSha256)
            addRow(
                "签名方案",
                (if (current.hasMultipleSigners) "多签名者" else "单签名") +
                    (if (current.hasSigningHistory) " · 存在签名轮换历史（v3）" else "")
            )
            addRow("安装来源", current.installer)
            addRow("UID", current.uid.toString())
            addRow("targetSdk", current.targetSdk.toString())
            addRow("可调试（debuggable）", if (current.debuggable) "是（含 android:debuggable，可被任意调试器附加）" else "否")
            addRow("首次安装 / 最近更新", TimeFormat.full(current.firstInstallTime) + " / " + TimeFormat.full(current.lastUpdateTime))
            addRow("APK 路径", current.sourceDir)
        }

        val planLevel = if (plan.isEmpty) RiskLevel.UNKNOWN else RiskLevel.GUARDED
        UiKit.applyLevelCard(binding.planCard, planLevel)
        val planContainer = RiskConfig.onContainerColor(this, planLevel)
        binding.planTitle.setTextColor(planContainer)
        binding.planBody.setTextColor(planContainer)
        binding.planTitle.text = if (plan.isEmpty) "尚未生成身份方案" else "已生成方案（构建期生效）"
        binding.planBody.text = if (plan.isEmpty) {
            "点「生成随机身份」可得到一个乱码包名，或直接输入自定义包名后保存为方案。" +
                "方案只保存在本应用私有存储，不会改动当前安装。"
        } else {
            "目标包名：" + plan.packageName + "（当前 " + current.packageName + "）\n" +
                "签名别名：" + plan.keyAlias + " · 生成时间 " + TimeFormat.full(plan.generatedAt) + "\n" +
                "该方案需要重新构建并安装后才会生效。"
        }

        binding.planList.removeAllViews()
        if (!plan.isEmpty) {
            addPlanRow("目标包名", plan.packageName)
            addPlanRow("是否与原包名相同", if (plan.packageName == current.packageName) "相同（不会产生新应用）" else "不同（将作为独立应用共存）")
            addPlanRow("签名别名 / 口令", plan.keyAlias + " / " + plan.keyPassword)
            addPlanRow("密钥库文件", plan.keystoreFile)
            addPlanRow("下一步", "点「复制方案与命令」，在电脑上执行即可重新构建")
        }
        binding.btnSaveIdentity.isEnabled = !binding.inputPackageName.text.isNullOrEmpty()
        binding.btnCopyIdentity.isEnabled = !plan.isEmpty
        binding.btnClearIdentity.isEnabled = !plan.isEmpty
    }

    private fun addRow(label: String, value: String) {
        val row = UiKit.addStatusRow(binding.currentIdentityList, label)
        UiKit.renderStatusRow(row, value, RiskLevel.STATUS)
    }

    private fun addPlanRow(label: String, value: String) {
        val row = UiKit.addStatusRow(binding.planList, label)
        UiKit.renderStatusRow(row, value, RiskLevel.GUARDED)
    }
}
