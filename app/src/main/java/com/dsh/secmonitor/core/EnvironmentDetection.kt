package com.dsh.secmonitor.core

/**
 * 虚拟化环境（虚拟机 / 模拟器）检测的模型与判定。
 *
 * 检查项参考了开源项目 strazzere/anti-emulator（Apache-2.0，github.com/strazzere/anti-emulator）的检查分类：
 * 设备属性、QEMU 相关文件与管道、/proc 中的虚拟化标记、传感器与硬件特征等；
 * 本项目按其思路用**公开 API + 公开文件路径**重新实现，不引入该库依赖（它自 2021 年后未再更新）。
 *
 * 三条原则与本项目其它检测一致：
 * 1. 每项检查独立给出「状态 / 强度 / 证据 / 实现来源」，证据里放**实际观测到的值**；
 * 2. 无法判断时保持灰色未知，绝不猜成「物理机」；
 * 3. 处于虚拟机中**本身不是攻击**，只意味着结论可信度下降、环境可能被宿主观察。
 *
 * 关于权限：本模块**不需要任何权限**。常见的模拟器痕迹都在 /dev、/proc、/sys、/system 等公开路径，
 * 用 File.exists() 与普通文件读取即可，跟外部存储权限没有任何关系。
 */

enum class EnvCheckStatus(val label: String) {
    HIT("检测到"),
    CLEAR("未发现"),
    UNAVAILABLE("无法检查")
}

enum class EnvCheckStrength(val label: String) {
    STRONG("强证据"),
    MEDIUM("中等证据"),
    WEAK("弱证据")
}

data class EnvCheckResult(
    val id: String,
    val title: String,
    val status: EnvCheckStatus,
    val strength: EnvCheckStrength,
    /** 实际观测到的证据（原始值 / 命中路径），便于用户核对。 */
    val evidence: String,
    val implementation: String,
    /** 是否仅在「增强模式」下执行的检测项。 */
    val enhancedOnly: Boolean = false
)

data class EnvironmentAssessment(
    val level: RiskLevel,
    val title: String,
    val detail: String,
    val strongHits: Int,
    val mediumHits: Int,
    val weakHits: Int,
    val unavailable: Int,
    val checkedCount: Int
)

object EnvCheckIds {
    const val WINDOWS_ENV = "env_windows"
    const val VIRTUAL_ENV = "env_virtual_app"
    const val MULTI_OPEN = "env_multi_open"
    const val VPN_PROXY = "env_vpn_proxy"
    const val AUDIO_RECORDING = "env_audio_recording"
    const val HOOK_ARTIFACTS = "env_hook_artifacts"
    const val BUILD_IDENTITY = "env_build_identity"
    const val EMULATOR_FILES = "env_emulator_files"
    const val QEMU_PROPS = "env_qemu_props"
    const val PROC_MARKERS = "env_proc_markers"
    const val GPU_RENDERER = "env_gpu_renderer"
    const val MEDIA_CODECS = "env_media_codecs"
    const val SENSORS = "env_sensors"
    const val INPUT_DEVICES = "env_input_devices"
    const val HARDWARE_FEATURES = "env_hardware_features"
    const val ABI = "env_abi"
    const val SYSFS_HARDWARE = "env_sysfs_hardware"
    const val BATTERY_PROFILE = "env_battery_profile"
    const val EMULATOR_PACKAGES = "env_emulator_packages"
    const val VIRTUAL_APP_CONTAINER = "env_virtual_app_container"
    const val TELEPHONY_BASIC = "env_telephony_basic"
    // 增强模式专属
    const val ENHANCED_TELEPHONY = "env_enhanced_telephony"
    const val ENHANCED_LOCATION_CELL_WIFI = "env_enhanced_location_cell_wifi"
    const val ENHANCED_BLUETOOTH = "env_enhanced_bluetooth"
    const val ENHANCED_SENSOR_SAMPLING = "env_enhanced_sensor_sampling"
}

/**
 * 已知的虚拟化 / 模拟器 / 多开容器特征。
 *
 * 关键词表参考 strazzere/anti-emulator、OWASP MASTG 与常见模拟器（Goldfish、Ranchu、Cuttlefish、
 * Genymotion、BlueStacks、Nox、MuMu、LDPlayer、MEmu、VirtualBox、VMware、WSA、Waydroid、Redroid 等）的公开特征字符串。
 */
object EmulatorSignatures {

    /**
     * Build 字段中出现即高度可疑的片段（小写子串匹配，已剔除容易误伤真机的短词如 nox/andy）。
     * 短词单独放入 [BUILD_TOKEN_KEYWORDS] 按词边界匹配，避免 knox 误命中 nox、candy/sandy 误命中 andy。
     */
    val BUILD_KEYWORDS = listOf(
        "goldfish",
        "ranchu",
        "sdk_gphone",
        "sdk_google",
        "sdk_phone",
        "google_sdk",
        "emulator",
        "generic_x86",
        "generic_x86_64",
        "genymotion",
        "androvm",
        "bluestacks",
        "bignox",
        "memu",
        "ldplayer",
        "leidian",
        "mumu",
        "microvirt",
        "droid4x",
        "windroye",
        "xeplayer",
        "koplayer",
        "youwave",
        "virtualbox",
        "vmware",
        "subsystem for android",
        "cuttlefish",
        "crosvm",
        "redroid",
        "android x86",
        "waydroid",
        "anbox",
        "cloudphone",
        "armcloud"
    )

    /** 仅按独立词边界匹配的短关键词（避免 knox→nox、candy/sandy→andy 等真机误报）。 */
    val BUILD_TOKEN_KEYWORDS = listOf(
        "nox",
        "andy",
        "vbox",
        "ttvm",
        "tiantian",
        "emu64",
        "vsoc"
    )

    /**
     * /proc 与 /sys DMI 中的虚拟化标记。
     * 注意：刻意移除 `kvm` 与 `virtio`，因为现代真机 GKI 内核（Android 13+ pKVM / Qualcomm Gunyah / AVF）
     * 合法包含 `kvm-arm.mode=protected` 与 `virtio_*` 驱动，不能当作虚拟机证据。
     */
    val PROC_KEYWORDS = listOf(
        "qemu",
        "goldfish",
        "ranchu",
        "virtualbox",
        "vboxguest",
        "vmware",
        "microsoft-standard",
        "microsoft corporation",
        "bhyve",
        "crosvm",
        "bochs",
        "parallels",
        "cuttlefish",
        "genymotion",
        "bluestacks",
        "microvirt",
        "waydroid",
        "anbox",
        "intel(r) core",
        "amd ryzen",
        "intel(r) xeon"
    )

    /**
     * 只在模拟器 / 虚拟机里才存在的文件或目录（全部位于公开系统路径，读取无需任何权限）。
     * 注意：刻意不包含 `/sys/module/virtio_pci` 或 `/sys/bus/virtio`，因为 Android 12+ GKI 真机内核也会编入 virtio 模块。
     */
    val EMULATOR_PATHS = listOf(
        "/dev/qemu_pipe",
        "/dev/goldfish_pipe",
        "/dev/goldfish_sync",
        "/dev/socket/qemud",
        "/dev/socket/baseband_genyd",
        "/dev/socket/genyd",
        "/dev/qemu_trace",
        "/dev/vboxguest",
        "/dev/vboxuser",
        "/dev/anbox_binder",
        "/system/bin/qemud",
        "/system/lib/libc_malloc_debug_qemu.so",
        "/system/lib64/libc_malloc_debug_qemu.so",
        "/system/lib/libgoldfish-rild.so",
        "/system/lib64/libgoldfish-rild.so",
        "/init.goldfish.rc",
        "/init.ranchu.rc",
        "/fstab.goldfish",
        "/fstab.ranchu",
        "/sys/qemu_trace",
        "/sys/module/vboxguest",
        "/system/bin/androVM-prop",
        "/system/bin/microvirt-prop",
        "/system/bin/microvirtd",
        "/system/bin/microvirt_setprop",
        "/system/bin/nox-prop",
        "/system/bin/nox-vbox-sf",
        "/system/bin/noxd",
        "/system/bin/ttVM-prop",
        "/system/bin/genybaseband",
        "/system/bin/genymotion-vbox-sf",
        "/system/bin/bstfolderd",
        "/system/bin/bstshutdown",
        "/system/bin/ldinit",
        "/system/bin/ldmountsf",
        "/system/bin/waydroid-sensord",
        "/vendor/bin/qemu-props",
        "/fstab.vbox86",
        "/init.vbox86.rc",
        "/ueventd.vbox86.rc",
        "/fstab.nox",
        "/init.nox.rc",
        "/init.ttVM_x86.rc",
        "/fstab.ttVM_x86",
        "/ueventd.android_x86.rc",
        "/x86.prop"
    )

    /** OpenGL 渲染器命中即强证据的关键词（明确软件/模拟器渲染；不误伤硬件 ANGLE）。 */
    val GPU_STRONG_KEYWORDS = listOf(
        "swiftshader",
        "lavapipe",
        "android emulator",
        "opengl es translator",
        "llvmpipe",
        "softpipe",
        "virgl",
        "bluestacks",
        "virtualbox",
        "vmware",
        "svga3d",
        "goldfish",
        "ranchu",
        "vbox"
    )

    /** OpenGL 渲染器中等证据关键词（桌面显卡透传 / Mesa）。 */
    val GPU_MEDIUM_KEYWORDS = listOf(
        "mesa",
        "direct3d",
        "geforce",
        "radeon",
        "intel(r) uhd",
        "intel(r) iris",
        "intel(r) hd graphics",
        "quadro",
        "rtx ",
        "gtx "
    )

    /** 虚拟输入设备名称关键词。 */
    val INPUT_DEVICE_KEYWORDS = listOf(
        "qwerty2",
        "goldfish",
        "ranchu",
        "virtio",
        "qemu",
        "virtualbox",
        "vbox",
        "vmware",
        "genymotion",
        "bluestacks",
        "at translated set 2",
        "android emulator",
        "cuttlefish"
    )

    /** 常见模拟器组件与多开/虚拟机应用包名（配合 Manifest <queries> 声明，无需 QUERY_ALL_PACKAGES）。 */
    val EMULATOR_AND_VIRTUAL_APP_PACKAGES = listOf(
        "com.bluestacks.appmart",
        "com.bluestacks.settings",
        "com.bluestacks.home",
        "com.bignox.app.store.hd",
        "com.vphone.launcher",
        "com.microvirt.launcher",
        "com.mumu.launcher",
        "com.ldmnq.launcher3",
        "com.google.android.launcher.layouts.genymotion",
        "com.vmos.pro",
        "com.vmos.glb",
        "com.vphonegaga.titan",
        "com.lbe.parallel.intl",
        "com.excelliance.dualaid",
        "com.ludashi.dualspace",
        "me.weishu.exp",
        "io.va.exposed",
        "top.niunaijun.blackboxa64"
    )

    /** 虚拟容器 / 多开框架在 /proc/self/maps 中的常见库名。 */
    val VIRTUAL_CONTAINER_MAP_KEYWORDS = listOf(
        "libva++",
        "libva-native",
        "libblackbox",
        "liblbe",
        "libdualspace",
        "com.lbe.parallel",
        "io.va.exposed",
        "com.vmos"
    )

    /** Android 模拟器默认测试号段。 */
    val EMULATOR_PHONE_NUMBERS = listOf(
        "15555215554", "15555215556", "15555215558", "15555215560",
        "15555215562", "15555215564", "15555215566", "15555215568",
        "15555215570", "15555215572", "15555215574", "15555215576",
        "15555215578", "15555215580", "15555215582", "15555215584",
        "15555218135"
    )

    /** 模拟器常见默认虚拟 Wi-Fi SSID。 */
    val EMULATOR_WIFI_SSIDS = listOf(
        "AndroidWifi",
        "VirtWifi",
        "WiredSSID",
        "BlueStacks",
        "Genymotion"
    )
}

object EnvironmentAssessmentEvaluator {

    /**
     * 纯函数：由各检查项得出虚拟化环境结论。
     *
     * 分级：命中强证据 → 橙色「潜在风险」（结论可信度下降）；只有中/弱证据 → 黄色「需要注意」；
     * 一项都没有 → 灰色「未检测到」，并写明这不等于设备一定是物理机。
     */
    fun evaluate(results: List<EnvCheckResult>): EnvironmentAssessment {
        if (results.isEmpty()) {
            return EnvironmentAssessment(
                level = RiskLevel.UNKNOWN,
                title = "尚未执行虚拟化环境检测",
                detail = "还没有可用的检查结果，因此不做任何判断。",
                strongHits = 0, mediumHits = 0, weakHits = 0, unavailable = 0, checkedCount = 0
            )
        }
        val strong = results.filter { it.status == EnvCheckStatus.HIT && it.strength == EnvCheckStrength.STRONG }
        val medium = results.filter { it.status == EnvCheckStatus.HIT && it.strength == EnvCheckStrength.MEDIUM }
        val weak = results.filter { it.status == EnvCheckStatus.HIT && it.strength == EnvCheckStrength.WEAK }
        val unavailable = results.filter { it.status == EnvCheckStatus.UNAVAILABLE }
        val coverageNote = if (unavailable.isEmpty()) {
            ""
        } else {
            "另有 " + unavailable.size + " 项无法检查（" + unavailable.joinToString("、") { it.title } + "），本轮覆盖不完整。"
        }

        if (strong.isNotEmpty()) {
            return EnvironmentAssessment(
                level = RiskLevel.POTENTIAL,
                title = "检测到虚拟机 / 模拟器特征（强证据 " + strong.size + " 项）",
                detail = "命中强证据：" + strong.joinToString("、") { it.title } + "。" +
                    "当前应用很可能运行在虚拟机或模拟器中。这本身不是攻击，" +
                    "但意味着：本应用的其余检测结论都可能被宿主观察或干预，可信度需要相应降低；" +
                    "同时虚拟化环境的硬件与属性往往不完整，相关检测结论仅供参考。" + coverageNote,
                strongHits = strong.size,
                mediumHits = medium.size,
                weakHits = weak.size,
                unavailable = unavailable.size,
                checkedCount = results.size
            )
        }

        val hits = medium.size + weak.size
        if (hits > 0) {
            return EnvironmentAssessment(
                level = RiskLevel.NOTICE,
                title = "检测到疑似虚拟化环境特征（" + hits + " 项）",
                detail = "命中：" + (medium + weak).joinToString("、") { it.title } + "。" +
                    "这些迹象也可能来自定制的系统镜像、开发版固件或虚拟化的兼容层，" +
                    "因此只给黄色「需要注意」，不直接判定为虚拟机。" + coverageNote,
                strongHits = 0,
                mediumHits = medium.size,
                weakHits = weak.size,
                unavailable = unavailable.size,
                checkedCount = results.size
            )
        }

        return EnvironmentAssessment(
            level = RiskLevel.UNKNOWN,
            title = "未检测到虚拟化环境特征",
            detail = "本轮共执行 " + results.size + " 项检查，均未发现虚拟机 / 模拟器特征。" +
                "但这**不等于**设备一定是物理机：定制系统镜像、被改写的构建属性、以及更隐蔽的虚拟化方案都可能让这些检查失效，" +
                "因此这里显示为灰色「未知」而不是绿色「安全」。" + coverageNote,
            strongHits = 0,
            mediumHits = 0,
            weakHits = 0,
            unavailable = unavailable.size,
            checkedCount = results.size
        )
    }
}
