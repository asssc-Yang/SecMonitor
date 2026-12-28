package com.dsh.secmonitor.core

/**
 * 复刻「梆梆风控 SDK」检查清单所需的纯判定逻辑。
 *
 * 对标关系（左侧为对方方法名，右侧为本项目等价实现）：
 *
 * | 对方 | 本项目 | 能力边界 |
 * | --- | --- | --- |
 * | checkEmulatorStatus | EnvironmentDetector 的六项（已有） | 公开特征库 |
 * | checkWindowsEmulatorStatus | [WindowsEnvClassifier] | WSA / Windows 环境专项 |
 * | checkVirtualEnvStatus | [VirtualEnvClassifier] | 只能看痕迹，看不到真实容器 |
 * | checkMultiOpenStatus | [MultiOpenClassifier] | 只能看数据目录与已知包名 |
 * | checkHttpProxyStatus / checkVpnProxyStatus | [VpnProxyClassifier] | 读系统属性 + 网卡名，不联网 |
 * | checkInlineHook / checkRiskFrameStatus | [HookScanner]（/proc/self/maps 扫描） | **弱化版**：只能查映射痕迹，做不到真正的 Inline Hook 校验 |
 * | checkActiveAudioRecording / checkMicrophone | EnvironmentDetector 的录音检查 | API 29+ 可能返回空 |
 *
 * 所有判定都遵循同一条底线：**查不到就是「无法检查」，不写成「未发现」**。
 */

/** /proc/self/maps 扫描结果。 */
data class HookScanResult(
    val scanned: Boolean,
    val matchedTokens: List<String>,
    val sampleLines: List<String>,
    val totalLines: Int
)

object HookScanner {

    /**
     * 注入框架 / Hook 框架在进程内存映射里留下的痕迹。
     *
     * 这是「弱化版」的 Inline Hook 检测：只能看到被映射进来的模块名，
     * 无法校验函数入口字节是否被改写（那需要 native 层）。
     */
    val HOOK_TOKENS = listOf(
        "frida",
        "gum-js-loop",
        "gadget",
        "xposed",
        "edxposed",
        "lsposed",
        "substrate",
        "magisk",
        "riru",
        "zygisk",
        "virtualapp",
        "io.virtualapp",
        "vmos",
        "dualapp",
        "parallel"
    )

    fun scanMaps(text: String): HookScanResult {
        if (text.isEmpty()) {
            return HookScanResult(scanned = false, matchedTokens = emptyList(), sampleLines = emptyList(), totalLines = 0)
        }
        val lines = text.split('\n')
        val matched = LinkedHashSet<String>()
        val samples = ArrayList<String>()
        lines.forEach { line ->
            val lower = line.lowercase()
            HOOK_TOKENS.forEach { token ->
                if (lower.contains(token)) {
                    matched += token
                    if (samples.size < 6) {
                        samples += line.trim().take(120)
                    }
                }
            }
        }
        return HookScanResult(
            scanned = true,
            matchedTokens = matched.toList(),
            sampleLines = samples,
            totalLines = lines.size
        )
    }
}

/** 虚拟环境（应用内虚拟机：VMOS / VirtualApp / 沙箱）判定。 */
object VirtualEnvClassifier {

    /** 数据目录里出现即高度可疑的片段（容器类工具通常把应用数据放在自己的沙箱下）。 */
    val DATA_DIR_TOKENS = listOf(
        "parallel",
        "dualaid",
        "clone",
        "virtual",
        "vmos",
        "sandbox",
        "virtualapp",
        "multiopen",
        "appclone"
    )

    data class Assessment(
        val level: RiskLevel,
        val title: String,
        val detail: String,
        val hit: Boolean
    )

    fun assess(dataDir: String, mapsTokens: List<String>, knownPackages: List<String>): Assessment {
        val dirHits = DATA_DIR_TOKENS.filter { dataDir.lowercase().contains(it) }
        val mapsHits = mapsTokens.filter {
            it in listOf("virtualapp", "io.virtualapp", "vmos", "dualapp", "parallel")
        }
        val total = dirHits.size + mapsHits.size + knownPackages.size
        if (total == 0) {
            return Assessment(
                level = RiskLevel.STATUS,
                title = "未发现应用内虚拟机痕迹",
                detail = "数据目录（" + dataDir + "）与内存映射中都未发现 VMOS / VirtualApp / 沙箱类痕迹；" +
                    "已知的虚拟环境包名也未命中。注意：容器类工具可以改名与隐藏，" +
                    "因此「未发现」不等于一定运行在真机上。",
                hit = false
            )
        }
        val parts = ArrayList<String>()
        if (dirHits.isNotEmpty()) parts += "数据目录命中 " + dirHits.joinToString("、")
        if (mapsHits.isNotEmpty()) parts += "内存映射命中 " + mapsHits.joinToString("、")
        if (knownPackages.isNotEmpty()) parts += "已安装 " + knownPackages.joinToString("、")
        return Assessment(
            level = RiskLevel.POTENTIAL,
            title = "检测到应用内虚拟机 / 沙箱痕迹",
            detail = parts.joinToString("；") + "。" +
                "这类痕迹通常来自 VMOS、VirtualApp、多开容器等把应用跑在其私有沙箱里的工具。" +
                "注意：本项只看痕迹，无法确认容器身份，也不代表设备被恶意利用。",
            hit = true
        )
    }
}

/** 多开 / 分身判定。 */
object MultiOpenClassifier {

    val DATA_DIR_TOKENS = listOf("parallel", "dualaid", "clone", "dual", "multiopen", "appclone")
    val KNOWN_PACKAGES_DESC = "已知多开/分身应用包名（可能不完整，且可改名躲避）"

    data class Assessment(
        val level: RiskLevel,
        val title: String,
        val detail: String,
        val hit: Boolean
    )

    fun assess(dataDir: String, knownPackages: List<String>): Assessment {
        val dirHits = DATA_DIR_TOKENS.filter { dataDir.lowercase().contains(it) }
        if (dirHits.isEmpty() && knownPackages.isEmpty()) {
            return Assessment(
                level = RiskLevel.STATUS,
                title = "未发现多开 / 分身痕迹",
                detail = "数据目录与已知多开应用包名均未命中。多开工具可改名，因此「未发现」不等于一定没有被多开。",
                hit = false
            )
        }
        val parts = ArrayList<String>()
        if (dirHits.isNotEmpty()) parts += "数据目录命中 " + dirHits.joinToString("、")
        if (knownPackages.isNotEmpty()) parts += "已安装 " + knownPackages.joinToString("、")
        return Assessment(
            level = RiskLevel.NOTICE,
            title = "检测到多开 / 分身痕迹",
            detail = parts.joinToString("；") + "。多开本身是中性功能（很多人用它分开工作与私人账号），" +
                "本应用只如实记录，不作评价。",
            hit = true
        )
    }
}

/** 代理 / VPN 判定（读系统属性与网卡名，不联网、不需要权限）。 */
object VpnProxyClassifier {

    val VPN_INTERFACE_TOKENS = listOf("tun", "tap", "ppp", "wg", "utun", "clash", "vpn")

    data class Assessment(
        val level: RiskLevel,
        val title: String,
        val detail: String,
        val hit: Boolean
    )

    fun assess(proxyHost: String?, vpnInterfaces: List<String>): Assessment {
        val hasProxy = !proxyHost.isNullOrBlank()
        val hasVpn = vpnInterfaces.isNotEmpty()
        if (!hasProxy && !hasVpn) {
            return Assessment(
                level = RiskLevel.STATUS,
                title = "未发现代理 / VPN 环境",
                detail = "系统代理属性为空，网卡列表中也未发现 tun/tap/ppp/wg 等 VPN 虚拟网卡。",
                hit = false
            )
        }
        val parts = ArrayList<String>()
        if (hasProxy) parts += "系统代理指向 " + proxyHost
        if (hasVpn) parts += "VPN 网卡 " + vpnInterfaces.joinToString("、")
        return Assessment(
            level = RiskLevel.NOTICE,
            title = "检测到代理或 VPN 环境",
            detail = parts.joinToString("；") + "。这属于中性的网络配置事实（企业网络、隐私工具都会用），" +
                "但意味着流量会经过本机之外的节点，请自行确认是否为你的预期配置。",
            hit = true
        )
    }
}

/** Windows 上的 Android 环境（WSA / 桌面模拟器）判定。 */
object WindowsEnvClassifier {

    data class Assessment(
        val level: RiskLevel,
        val title: String,
        val detail: String,
        val hit: Boolean
    )

    private val WSA_TOKENS = listOf("subsystem for android", "windows", "wsa")

    fun assess(brand: String, model: String, hardware: String, manufacturer: String, abis: List<String>): Assessment {
        val fields = listOf(
            "Build.BRAND" to brand,
            "Build.MODEL" to model,
            "Build.HARDWARE" to hardware,
            "Build.MANUFACTURER" to manufacturer
        )
        val hits = ArrayList<String>()
        fields.forEach { (name, value) ->
            val lower = value.lowercase()
            if (lower.isBlank()) return@forEach
            WSA_TOKENS.forEach { token ->
                if (lower.contains(token)) hits += name + "=" + value + "（命中 " + token + "）"
            }
        }
        val pureX86 = abis.isNotEmpty() && abis.none { it.startsWith("arm") } && abis.any { it.startsWith("x86") }
        if (hits.isEmpty() && !pureX86) {
            return Assessment(
                level = RiskLevel.STATUS,
                title = "未发现 Windows 安卓环境特征",
                detail = "Build 字段与 ABI 都不像 WSA / 桌面模拟器。",
                hit = false
            )
        }
        val parts = ArrayList<String>()
        if (hits.isNotEmpty()) parts += hits.joinToString("；")
        if (pureX86) parts += "ABI 仅 x86 系（" + abis.joinToString(", ") + "）"
        return Assessment(
            level = RiskLevel.POTENTIAL,
            title = "疑似运行在 Windows 的安卓环境（WSA / 桌面模拟器）",
            detail = parts.joinToString("；") + "。" +
                "Windows 子系统与桌面模拟器会把 Android 跑在桌面虚拟化层里，" +
                "传感器的、电话、蓝牙等硬件特征通常不完整。这本身不是安全问题。",
            hit = true
        )
    }
}
