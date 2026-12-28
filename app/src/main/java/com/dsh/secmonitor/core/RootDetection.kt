package com.dsh.secmonitor.core

/**
 * Root 检测的模型与判定逻辑。
 *
 * 设计原则与项目其它检测一致：
 * 1. 每一项检查独立呈现（标题 / 状态 / 强度 / 证据 / 实现来源），不把结果压成一个布尔值；
 * 2. **未检测到 ≠ 未 root**：root 可以被 Magisk DenyList、Zygisk、Root 隐藏应用等绕过，
 *    因此「未检测到」只能显示为灰色未知，绝不允许显示成绿色「安全」；
 * 3. 无法执行的检查（例如原生库加载失败）必须标记为「无法检查」，不能当作「未发现」；
 * 4. root 本身不等于恶意：用户自己刷机 root 也会命中同样的证据，文案必须说明这一点。
 */

/** 检查分组：Root/系统完整性 与 运行时完整性（后者不参与 root 结论）。 */
enum class RootCheckGroup(val label: String) {
    ROOT("Root / 系统完整性"),
    RUNTIME("运行时完整性（不参与 root 判定）")
}

/** 单项检查的状态。 */
enum class RootCheckStatus(val label: String) {
    /** 检测到该迹象。 */
    HIT("检测到"),

    /** 未发现该迹象。 */
    CLEAR("未发现"),

    /** 无法执行该检查（能力受限），**不能**当作「未发现」。 */
    UNAVAILABLE("无法检查")
}

/** 证据强度：强证据可以直接支撑「很可能已 root」的结论。 */
enum class RootCheckStrength(val label: String) {
    STRONG("强证据"),
    MEDIUM("中等证据"),
    WEAK("弱证据"),
    INFO("信息")
}

/** 单项检查结果。 */
data class RootCheckResult(
    val id: String,
    val title: String,
    val group: RootCheckGroup,
    val status: RootCheckStatus,
    val strength: RootCheckStrength,
    /** 具体证据（例如实际命中的文件路径），便于用户核对，而不是只有一个「是/否」。 */
    val evidence: String,
    /** 该项检查由谁实现（便于区分 RootBeer 与本项目补充项）。 */
    val implementation: String,
    /** 是否仅在「增强模式」下执行的检测项。 */
    val enhancedOnly: Boolean = false
)

/** Root 总体结论。 */
data class RootAssessment(
    val level: RiskLevel,
    val title: String,
    val detail: String,
    val strongHits: Int,
    val mediumHits: Int,
    val weakHits: Int,
    val unavailable: Int,
    val checkedCount: Int
)

/** 检查项 ID 常量。 */
object RootCheckIds {
    const val BOOTLOADER_LOCK = "bootloader_lock"
    const val KEY_ATTESTATION = "key_attestation"
    const val KERNEL_VERSION = "kernel_version"
    const val SELINUX_STATUS = "selinux_status"
    const val SYSTEM_PROPS_DETAIL = "system_props_detail"
    const val PROC_MAPS_HOOKS = "proc_maps_hooks"
    const val SMAPS_INLINE_HOOK = "smaps_inline_hook"
    const val MOUNT_ANOMALIES = "mount_anomalies"
    const val HOOK_RUNTIME = "hook_runtime"
    const val XPOSED_MODULES = "xposed_modules"
    const val SYSCALL_STAT_PROBE = "syscall_stat_probe"
    const val SU_BINARY = "su_binary"
    const val SU_EXISTS = "su_exists"
    const val PATH_BINARIES = "path_binaries"
    const val MAGISK_BINARY = "magisk_binary"
    const val DANGEROUS_PROPS = "dangerous_props"
    const val TEST_KEYS = "test_keys"
    const val NATIVE = "native"
    const val ROOT_APPS = "root_apps"
    const val CLOAKING_APPS = "cloaking_apps"
    const val RW_PATHS = "rw_paths"
    const val WRITABLE_SYSTEM_DIRS = "writable_system_dirs"
    const val BUSYBOX = "busybox"
    const val DANGEROUS_APPS = "dangerous_apps"
    const val MODERN_ROOT_APPS = "modern_root_apps"
    const val SU_PATH_SCAN = "su_path_scan"
    const val MAGISK_PATHS = "magisk_paths"
    // 运行时完整性
    const val DEBUGGER = "debugger"
    const val TRACER_PID = "tracer_pid"
    const val FRIDA_RUNTIME = "frida_runtime"
    const val OPEN_FD_HOOKS = "open_fd_hooks"
    const val USER_CA_CERTS = "user_ca_certs"
    const val ADB = "adb"
    const val DEVELOPER_OPTIONS = "developer_options"
    // 增强模式专属
    const val ENHANCED_SU_PROBE = "enhanced_su_probe"
    const val ENHANCED_ROOT_PRIV_FS = "enhanced_root_priv_fs"
}

object RootAssessmentEvaluator {

    /** 纯函数：只依据 [RootCheckGroup.ROOT] 分组的检查项得出 root 结论。 */
    fun evaluate(results: List<RootCheckResult>): RootAssessment {
        val root = results.filter { it.group == RootCheckGroup.ROOT }
        if (root.isEmpty()) {
            return RootAssessment(
                level = RiskLevel.UNKNOWN,
                title = "尚未执行 root 检测",
                detail = "还没有可用的检查结果，因此不做任何判断。",
                strongHits = 0,
                mediumHits = 0,
                weakHits = 0,
                unavailable = 0,
                checkedCount = 0
            )
        }

        val strongHits = root.filter { it.status == RootCheckStatus.HIT && it.strength == RootCheckStrength.STRONG }
        val mediumHits = root.filter { it.status == RootCheckStatus.HIT && it.strength == RootCheckStrength.MEDIUM }
        val weakHits = root.filter { it.status == RootCheckStatus.HIT && it.strength == RootCheckStrength.WEAK }
        val unavailable = root.filter { it.status == RootCheckStatus.UNAVAILABLE }
        val hits = strongHits.size + mediumHits.size + weakHits.size

        val coverageNote = if (unavailable.isEmpty()) {
            ""
        } else {
            "另有 " + unavailable.size + " 项无法检查（" + unavailable.joinToString("、") { it.title } +
                "），本轮覆盖并不完整。"
        }

        if (strongHits.isNotEmpty()) {
            return RootAssessment(
                level = RiskLevel.HIGH,
                title = "检测到 root 迹象（强证据 " + strongHits.size + " 项）",
                detail = "命中强证据：" + strongHits.joinToString("、") { it.title } + "。" +
                    "该设备很可能已被获取最高权限（root）。这并不必然代表设备被恶意利用——用户自己刷机 root 也会得到同样的结果；" +
                    "但意味着本应用的检测与防护（例如截图防护 FLAG_SECURE、遮挡拦截）都可能被绕过，" +
                    "其余结论的可信度需要相应降低。" + coverageNote,
                strongHits = strongHits.size,
                mediumHits = mediumHits.size,
                weakHits = weakHits.size,
                unavailable = unavailable.size,
                checkedCount = root.size
            )
        }

        if (hits > 0) {
            return RootAssessment(
                level = RiskLevel.POTENTIAL,
                title = "检测到 root 相关迹象（" + hits + " 项中低强度证据）",
                detail = "命中：" + (mediumHits + weakHits).joinToString("、") { it.title } + "。" +
                    "这些迹象也可能来自用户自行安装的 root 管理 / 隐藏类应用，或来自被修改过的系统。" +
                    "本应用无法据此确认设备已被 root，因此只给「潜在风险」而不是「高风险」。" + coverageNote,
                strongHits = 0,
                mediumHits = mediumHits.size,
                weakHits = weakHits.size,
                unavailable = unavailable.size,
                checkedCount = root.size
            )
        }

        return RootAssessment(
            level = RiskLevel.UNKNOWN,
            title = "未检测到 root 迹象",
            detail = "本轮共执行 " + root.size + " 项检查，均未发现 root 迹象。" +
                "但这**不等于**设备未被 root：Magisk 的 DenyList / Zygisk、Root 隐藏类应用以及自定义内核，" +
                "都可以让这些检查全部失效。root 检测在原理上只能做到尽力而为，" +
                "因此这里显示为灰色「未知」而不是绿色「安全」。" + coverageNote,
            strongHits = 0,
            mediumHits = 0,
            weakHits = 0,
            unavailable = unavailable.size,
            checkedCount = root.size
        )
    }

    /** 运行时完整性是否命中（调试器 / ADB 等），用于界面单独提示。 */
    fun runtimeHits(results: List<RootCheckResult>): List<RootCheckResult> =
        results.filter { it.group == RootCheckGroup.RUNTIME && it.status == RootCheckStatus.HIT }
}
