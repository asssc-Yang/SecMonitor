package com.dsh.secmonitor.monitor

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.location.Location
import android.location.LocationManager
import android.media.MediaCodecList
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.telephony.TelephonyManager
import android.util.Log
import android.view.InputDevice
import androidx.core.content.ContextCompat
import com.dsh.secmonitor.core.EmulatorSignatures
import com.dsh.secmonitor.core.VpnProxyClassifier
import com.dsh.secmonitor.core.EnhancedDetectionConfig
import com.dsh.secmonitor.core.EnhancedPermissions
import com.dsh.secmonitor.core.EnvCheckIds
import com.dsh.secmonitor.core.EnvCheckResult
import com.dsh.secmonitor.core.EnvCheckStatus
import com.dsh.secmonitor.core.EnvCheckStrength
import com.dsh.secmonitor.core.EnvironmentAnalyzers
import java.io.File

/**
 * 虚拟化环境（虚拟机 / 模拟器 / 多开容器）深度检测。
 *
 * 标准模式（默认，零运行时权限）：
 * 1. 设备标识（Build 全字段 + RadioVersion 与 40+ 虚拟化关键词比对）；
 * 2. 模拟器 / 虚拟机专有文件与目录（45+ 公开路径）；
 * 3. 系统属性虚拟化痕迹（getprop 核查 QEMU / Ranchu / Goldfish / ARM 转译层 libhoudini / libndk_translation）；
 * 4. /proc 与 /sys DMI / VirtIO 虚拟化标记；
 * 5. OpenGL / GPU 渲染器特征（EGL14 离屏读取 GL_RENDERER / GL_VENDOR）；
 * 6. 媒体编解码器硬件特征（MediaCodecList 识别纯软件解码器与 goldfish 编解码器）；
 * 7. 传感器清单完整性（总数、核心 5 传感器、虚拟厂商名）；
 * 8. 系统输入设备特征（InputDevice 识别 qwerty2 / virtio / goldfish / VirtualBox 等）；
 * 9. CPU 架构（ABI）与 cpufreq / 温控节点拓扑；
 * 10. 硬件特性分布（PackageManager.hasSystemFeature）；
 * 11. 电池与供电硬件特征（只读粘性广播）；
 * 12. 模拟器与多开容器包名（通过 Manifest `<queries>`，无需 QUERY_ALL_PACKAGES）；
 * 13. 应用虚拟容器 / 多开空间特征（私有目录嵌套路径 + /proc/self/maps 多开库）；
 * 14. 基础基带与运营商属性（无需 READ_PHONE_STATE）。
 *
 * 增强模式（默认关闭，用户主动开启并按需授权后执行）：
 * - 【增强】电话 / SIM / 调制解调器模拟特征（需 READ_PHONE_STATE）；
 * - 【增强】虚拟 Wi-Fi SSID / 蜂窝基站 / 模拟定位特征（需 ACCESS_FINE_LOCATION）；
 * - 【增强】蓝牙硬件适配器特征（API 31+ 需 BLUETOOTH_CONNECT）；
 * - 【增强】动态传感器实时采样与零抖动虚拟值检测（~650ms 采样）。
 *
 * 必须在后台线程调用。
 */
class EnvironmentDetector(private val context: Context) {

    fun run(
        enhancedConfig: EnhancedDetectionConfig = EnhancedDetectionConfig(),
        cachedProps: Map<String, String>? = null
    ): List<EnvCheckResult> {
        val props = cachedProps ?: SystemPropReader.readAllProps()
        val results = ArrayList<EnvCheckResult>(20)

        // ==== 标准模式（零运行时权限）====
        results += checkBuildIdentity()
        results += checkEmulatorPaths()
        results += EnvironmentAnalyzers.assessQemuProperties(props)
        results += checkProcAndSysMarkers()
        results += checkGpuRenderer()
        results += checkMediaCodecs()
        results += checkSensors()
        results += checkInputDevices()
        results += checkHardwareFeatures()
        results += checkAbi()
        results += checkSysfsHardwareTopology()
        results += checkBatteryProfile()
        results += checkTelephonyBasic()
        results += checkEmulatorPackages()
        results += checkVirtualAppContainer()
        // v1.7.0 复刻项：代理/VPN 与录音占用（对方 checkHttpProxy/VpnProxyStatus、checkActiveAudioRecording）
        results += checkVpnProxy()
        results += checkAudioRecording()

        // ==== 增强模式（默认关闭；未授权限的项诚实记为「无法检查」）====
        if (enhancedConfig.enabled) {
            results += checkEnhancedTelephony()
            results += checkEnhancedLocationAndWifi()
            results += checkEnhancedBluetooth()
            results += SensorDynamicsProbe.sample(context)
        }

        return results
    }

    // ---------------------------------------------------------------------
    // 标准模式检查项
    // ---------------------------------------------------------------------

    private fun checkBuildIdentity(): EnvCheckResult {
        val radio = try {
            Build.getRadioVersion() ?: ""
        } catch (_: Throwable) {
            ""
        }
        val fields = linkedMapOf(
            "Build.FINGERPRINT" to Build.FINGERPRINT,
            "Build.HARDWARE" to Build.HARDWARE,
            "Build.PRODUCT" to Build.PRODUCT,
            "Build.MODEL" to Build.MODEL,
            "Build.BRAND" to Build.BRAND,
            "Build.MANUFACTURER" to Build.MANUFACTURER,
            "Build.DEVICE" to Build.DEVICE,
            "Build.BOARD" to Build.BOARD,
            "Build.BOOTLOADER" to Build.BOOTLOADER,
            "Build.HOST" to Build.HOST,
            "Build.RADIO" to radio
        )
        val hits = ArrayList<String>()
        fields.forEach { (name, value) ->
            val raw = value ?: ""
            if (raw.isEmpty()) return@forEach
            EnvironmentAnalyzers.matchesBuildValue(raw).forEach { keyword ->
                hits += "$name=$raw（命中 $keyword）"
            }
        }
        // 多项核心硬件字段同时为 unknown 也是典型虚拟机/定制镜像特征
        val unknownCore = listOf(Build.BOARD, Build.BOOTLOADER, Build.HARDWARE)
            .count { it.equals("unknown", ignoreCase = true) }
        if (unknownCore >= 2) {
            hits += "BOARD/BOOTLOADER/HARDWARE 中有 $unknownCore 项为 unknown"
        }
        if (radio == "1.0.0.0") {
            hits += "Build.RADIO=1.0.0.0（典型模拟器基带占位值）"
        }

        val strong = hits.any {
            it.startsWith("Build.FINGERPRINT") || it.startsWith("Build.HARDWARE") || it.startsWith("Build.PRODUCT")
        }
        val observed = fields.entries.joinToString("；") { "${it.key}=${it.value.ifEmpty { "空" }}" }
        return if (hits.isEmpty()) {
            EnvCheckResult(
                id = EnvCheckIds.BUILD_IDENTITY,
                title = "设备标识（Build 全字段与基带）",
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.STRONG,
                evidence = "未命中已知虚拟化关键词。原始值：$observed",
                implementation = "android.os.Build 公开字段（无需权限）"
            )
        } else {
            EnvCheckResult(
                id = EnvCheckIds.BUILD_IDENTITY,
                title = "设备标识（Build 全字段与基带）",
                status = EnvCheckStatus.HIT,
                strength = if (strong) EnvCheckStrength.STRONG else EnvCheckStrength.MEDIUM,
                evidence = "命中：${hits.distinct().take(6).joinToString("；")}。原始值：$observed",
                implementation = "android.os.Build 公开字段（无需权限）"
            )
        }
    }

    private fun checkEmulatorPaths(): EnvCheckResult {
        val found = ArrayList<String>()
        EmulatorSignatures.EMULATOR_PATHS.forEach { path ->
            try {
                if (File(path).exists()) found += path
            } catch (_: Throwable) {
            }
        }
        return EnvCheckResult(
            id = EnvCheckIds.EMULATOR_FILES,
            title = "模拟器 / 虚拟机专有文件与目录",
            status = if (found.isEmpty()) EnvCheckStatus.CLEAR else EnvCheckStatus.HIT,
            strength = EnvCheckStrength.STRONG,
            evidence = if (found.isEmpty()) {
                "已检查 ${EmulatorSignatures.EMULATOR_PATHS.size} 个常见模拟器/虚拟机路径（QEMU/Goldfish/Ranchu/VBox/Genymotion/Nox/BlueStacks/MEmu/LDPlayer/Waydroid 等），均不存在。"
            } else {
                "发现：${found.joinToString("、")}。这些路径只在模拟器 / 虚拟机镜像中存在。"
            },
            implementation = "File.exists()（公开系统路径，无需任何权限）"
        )
    }

    private fun checkProcAndSysMarkers(): EnvCheckResult {
        val genericSources = listOf(
            "/proc/cpuinfo",
            "/proc/cmdline",
            "/proc/bootconfig",
            "/proc/tty/drivers",
            "/sys/devices/virtual/dmi/id/sys_vendor",
            "/sys/devices/virtual/dmi/id/product_name",
            "/sys/devices/virtual/dmi/id/bios_vendor",
            "/sys/devices/virtual/dmi/id/board_vendor"
        )
        val hits = ArrayList<String>()
        val readable = ArrayList<String>()

        genericSources.forEach { path ->
            val text = readText(path) ?: return@forEach
            readable += path
            val lower = text.lowercase()
            // 仅在 /proc/cpuinfo 的 Flags/Features 行检查 hypervisor CPU 标志位，避免误伤真机内核参数
            if (path == "/proc/cpuinfo") {
                text.lineSequence().forEach { line ->
                    val l = line.lowercase()
                    if ((l.startsWith("flags") || l.startsWith("features")) && l.contains("hypervisor")) {
                        hits += "/proc/cpuinfo 含 hypervisor CPU 标志（${line.trim().take(80)}）"
                    }
                }
            }
            EmulatorSignatures.PROC_KEYWORDS.forEach { keyword ->
                if (lower.contains(keyword)) {
                    val line = text.split("\n").firstOrNull { it.lowercase().contains(keyword) } ?: ""
                    hits += "$path 含 $keyword（${line.trim().take(80)}）"
                }
            }
        }

        // /proc/version 仅匹配明确的虚拟机内核标识，不把真机 GKI / pKVM 误判为虚拟机
        readText("/proc/version")?.let { ver ->
            readable += "/proc/version"
            val lower = ver.lowercase()
            listOf("microsoft-standard", "goldfish", "ranchu", "qemu", "virtualbox", "genymotion", "bluestacks", "cuttlefish", "waydroid", "anbox")
                .forEach { kw ->
                    if (lower.contains(kw)) {
                        hits += "/proc/version 含 $kw（${ver.trim().take(80)}）"
                    }
                }
        }

        // /proc/misc 仅匹配明确的模拟器设备名，不匹配真机 pKVM 的 kvm 设备
        readText("/proc/misc")?.let { misc ->
            readable += "/proc/misc"
            val lower = misc.lowercase()
            listOf("qemu_pipe", "goldfish_pipe", "vboxguest").forEach { kw ->
                if (lower.contains(kw)) {
                    hits += "/proc/misc 含模拟器设备 $kw"
                }
            }
        }

        return when {
            hits.isNotEmpty() -> EnvCheckResult(
                id = EnvCheckIds.PROC_MARKERS,
                title = "/proc 与 /sys DMI 虚拟化标记",
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.STRONG,
                evidence = hits.distinct().take(6).joinToString("；"),
                implementation = "读取 /proc/* 与 /sys/devices/virtual/dmi（已排除真机 pKVM / VirtIO 合法驱动，无需权限）"
            )
            readable.isEmpty() -> EnvCheckResult(
                id = EnvCheckIds.PROC_MARKERS,
                title = "/proc 与 /sys DMI 虚拟化标记",
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.STRONG,
                evidence = "/proc 与 /sys 下的目标节点均不可读，本项未执行，不能当作「未发现」。",
                implementation = "读取 /proc 与 /sys 公开文本节点"
            )
            else -> EnvCheckResult(
                id = EnvCheckIds.PROC_MARKERS,
                title = "/proc 与 /sys DMI 虚拟化标记",
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.STRONG,
                evidence = "已读取 ${readable.size} 个节点（${readable.take(4).joinToString("、")}等），未发现 hypervisor / qemu / goldfish / DMI 虚拟机厂商标记。",
                implementation = "读取 /proc 与 /sys 公开文本节点"
            )
        }
    }

    private fun checkGpuRenderer(): EnvCheckResult {
        val info = EglGpuProbe.read()
        return EnvironmentAnalyzers.assessGpuRenderer(info?.renderer, info?.vendor, info?.version)
    }

    private fun checkMediaCodecs(): EnvCheckResult {
        val names = try {
            MediaCodecList(MediaCodecList.ALL_CODECS).codecInfos.map { it.name }.distinct()
        } catch (_: Throwable) {
            null
        }
        return EnvironmentAnalyzers.assessMediaCodecs(names)
    }

    private fun checkSensors(): EnvCheckResult {
        val manager = try {
            context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        } catch (_: Throwable) {
            null
        }
        val sensors = try {
            manager?.getSensorList(Sensor.TYPE_ALL) ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
        if (manager == null) {
            return EnvCheckResult(
                id = EnvCheckIds.SENSORS,
                title = "传感器清单完整性",
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "取不到 SensorManager，本项未执行。",
                implementation = "SensorManager.getSensorList(TYPE_ALL)（无需权限）"
            )
        }
        val types = sensors.map { it.type }.toSet()
        fun has(type: Int) = types.contains(type)
        val core = linkedMapOf(
            "加速度计" to has(Sensor.TYPE_ACCELEROMETER),
            "陀螺仪" to has(Sensor.TYPE_GYROSCOPE),
            "磁力计" to has(Sensor.TYPE_MAGNETIC_FIELD),
            "距离感应" to has(Sensor.TYPE_PROXIMITY),
            "光线感应" to has(Sensor.TYPE_LIGHT)
        )
        val vendors = sensors.mapNotNull { it.vendor?.trim()?.ifEmpty { null } }.distinct()
        val emuVendorTokens = listOf("goldfish", "ranchu", "genymotion", "qemu", "bluestacks", "virtualbox")
        // 真机系统通常也会自带若干 AOSP 合成传感器（如方向/旋转矢量，厂商为 Android Open Source Project）
        // 或虚拟距离传感器（厂商含 virtual），因此只检查：
        // 1) 核心物理传感器（加速度/陀螺仪）是否命中明确模拟器厂商；
        // 2) 或者全部传感器厂商里完全没有实体芯片厂商（全是 AOSP/Google）。
        val physicalAccelGyro = sensors.filter {
            it.type == Sensor.TYPE_ACCELEROMETER || it.type == Sensor.TYPE_GYROSCOPE
        }
        val explicitEmuVendor = physicalAccelGyro.mapNotNull { it.vendor }.firstOrNull { v ->
            val l = v.lowercase()
            emuVendorTokens.any { l.contains(it) }
        } ?: vendors.firstOrNull { v ->
            val l = v.lowercase()
            emuVendorTokens.any { l.contains(it) }
        }
        val allAospOnly = vendors.isNotEmpty() && vendors.all { v ->
            val l = v.lowercase()
            l.contains("android open source project") || l == "aosp" || l == "google" || l == "google inc."
        }
        val coreCount = core.values.count { it }
        val summary = "共 ${sensors.size} 个传感器 · " +
            core.entries.joinToString("、") { it.key + (if (it.value) "有" else "无") } +
            " · 厂商：" + (if (vendors.isEmpty()) "无" else vendors.take(4).joinToString("、"))

        val hit = sensors.isEmpty() || coreCount <= 1 || explicitEmuVendor != null || allAospOnly
        return EnvCheckResult(
            id = EnvCheckIds.SENSORS,
            title = "传感器清单完整性",
            status = if (hit) EnvCheckStatus.HIT else EnvCheckStatus.CLEAR,
            strength = if (sensors.isEmpty()) EnvCheckStrength.STRONG else EnvCheckStrength.MEDIUM,
            evidence = summary + if (hit) {
                (explicitEmuVendor?.let { "（命中模拟器传感器厂商：$it）" }
                    ?: if (allAospOnly) "（全部传感器均仅由 AOSP/Google 虚拟提供，无实体芯片厂商）" else "") +
                    "。真实手机通常具备多个实体芯片厂商的传感器；为空、核心传感器缺失或全部为模拟器虚拟传感器均属虚拟化特征。"
            } else {
                "。传感器清单与实体设备相符（真机同时含少量 AOSP 合成传感器属正常现象）。"
            },
            implementation = "SensorManager.getSensorList(TYPE_ALL)（无需权限）"
        )
    }

    private fun checkInputDevices(): EnvCheckResult {
        val names = try {
            InputDevice.getDeviceIds().map { id ->
                InputDevice.getDevice(id)?.name
            }.filterNotNull()
        } catch (_: Throwable) {
            null
        }
        return EnvironmentAnalyzers.assessInputDevices(names)
    }

    private fun checkHardwareFeatures(): EnvCheckResult {
        val pm = context.packageManager
        val features = linkedMapOf(
            "电话功能" to PackageManager.FEATURE_TELEPHONY,
            "蓝牙" to PackageManager.FEATURE_BLUETOOTH,
            "NFC" to PackageManager.FEATURE_NFC,
            "摄像头" to PackageManager.FEATURE_CAMERA_ANY,
            "触摸屏" to PackageManager.FEATURE_TOUCHSCREEN,
            "麦克风" to PackageManager.FEATURE_MICROPHONE,
            "GPS 定位" to PackageManager.FEATURE_LOCATION_GPS,
            "Wi-Fi" to PackageManager.FEATURE_WIFI
        )
        val present = LinkedHashMap<String, Boolean>()
        features.forEach { (name, feature) ->
            present[name] = try {
                pm.hasSystemFeature(feature)
            } catch (_: Throwable) {
                false
            }
        }
        val missing = present.filterValues { !it }.keys.toList()
        val summary = present.entries.joinToString("、") { it.key + (if (it.value) "有" else "无") }
        val hit = !present.getValue("触摸屏") || missing.size >= 4
        return EnvCheckResult(
            id = EnvCheckIds.HARDWARE_FEATURES,
            title = "硬件特征（系统特性）",
            status = if (hit) EnvCheckStatus.HIT else EnvCheckStatus.CLEAR,
            strength = EnvCheckStrength.MEDIUM,
            evidence = summary + if (hit) {
                "。真实手机通常具备触摸屏与多数硬件特性；缺少触摸屏或同时缺少 4 项以上，是虚拟机 / 兼容层的典型表现。"
            } else {
                "。硬件特性分布与真实设备相符。"
            },
            implementation = "PackageManager.hasSystemFeature（无需权限）"
        )
    }

    private fun checkAbi(): EnvCheckResult {
        val abis = Build.SUPPORTED_ABIS?.toList() ?: emptyList()
        val hasArm = abis.any { it.startsWith("arm") }
        val hasX86 = abis.any { it.startsWith("x86") }
        val text = abis.joinToString(", ")
        return when {
            abis.isEmpty() -> EnvCheckResult(
                id = EnvCheckIds.ABI,
                title = "CPU 架构（ABI）",
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.WEAK,
                evidence = "系统未提供 ABI 列表。",
                implementation = "Build.SUPPORTED_ABIS"
            )
            !hasArm && hasX86 -> EnvCheckResult(
                id = EnvCheckIds.ABI,
                title = "CPU 架构（ABI）",
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "仅支持 x86 架构：$text。真实 Android 手机几乎都是 arm64；纯 x86 通常是虚拟机 / 模拟器 / 兼容层（例如 WSA、BlueStacks）。",
                implementation = "Build.SUPPORTED_ABIS"
            )
            hasArm && hasX86 -> EnvCheckResult(
                id = EnvCheckIds.ABI,
                title = "CPU 架构（ABI）",
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "同时声明 x86 与 ARM ABI（$text），高度符合带 ARM 二进制转译层（libhoudini / libndk_translation）的 PC 模拟器或 WSA 特征。",
                implementation = "Build.SUPPORTED_ABIS"
            )
            else -> EnvCheckResult(
                id = EnvCheckIds.ABI,
                title = "CPU 架构（ABI）",
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.WEAK,
                evidence = "支持的 ABI：$text。",
                implementation = "Build.SUPPORTED_ABIS"
            )
        }
    }

    private fun checkSysfsHardwareTopology(): EnvCheckResult {
        val title = "硬件温控与 CPU 调频节点（/sys 拓扑）"
        val impl = "检查 /sys/class/thermal 与 /sys/devices/system/cpu/cpu0/cpufreq（无需权限）"
        val thermalDir = File("/sys/class/thermal")
        val thermalZones = runCatching {
            if (thermalDir.canRead()) thermalDir.list()?.count { it.startsWith("thermal_zone") } else null
        }.getOrNull()
        val cpufreqState = try {
            Os.stat("/sys/devices/system/cpu/cpu0/cpufreq")
            "exists"
        } catch (e: ErrnoException) {
            if (e.errno == OsConstants.ENOENT) "missing" else "restricted"
        } catch (_: Throwable) {
            "restricted"
        }
        val cores = Runtime.getRuntime().availableProcessors()

        if (thermalZones == null || cpufreqState == "restricted") {
            return EnvCheckResult(
                id = EnvCheckIds.SYSFS_HARDWARE,
                title = title,
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.WEAK,
                evidence = "受 Android SELinux 策略限制，部分 /sys 温控或调频节点对普通应用不可读（逻辑核数=$cores · 温控=${thermalZones ?: "受限"} · cpufreq=$cpufreqState），按「无法检查」记录。",
                implementation = impl
            )
        }

        val hit = (thermalZones == 0 && cpufreqState == "missing")
        return EnvCheckResult(
            id = EnvCheckIds.SYSFS_HARDWARE,
            title = title,
            status = if (hit) EnvCheckStatus.HIT else EnvCheckStatus.CLEAR,
            strength = EnvCheckStrength.WEAK,
            evidence = "逻辑 CPU 核数=$cores · 温控区数=$thermalZones · cpufreq 节点=${if (cpufreqState == "exists") "存在" else "缺失"}。" +
                if (hit) {
                    "真实手机芯片通常暴露温控与调频子系统，两者同时缺失多见于虚拟机/模拟器内核。"
                } else {
                    "底层温控或调频拓扑正常。"
                },
            implementation = impl
        )
    }

    private fun checkBatteryProfile(): EnvCheckResult {
        val intent = try {
            context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        } catch (_: Throwable) {
            null
        }
        if (intent == null) {
            return EnvironmentAnalyzers.assessBatteryProfile(null, null, null, null, null, null, null)
        }
        val present = if (intent.hasExtra(BatteryManager.EXTRA_PRESENT)) {
            intent.getBooleanExtra(BatteryManager.EXTRA_PRESENT, true)
        } else {
            null
        }
        val temp = if (intent.hasExtra(BatteryManager.EXTRA_TEMPERATURE)) {
            intent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE).takeIf { it != Int.MIN_VALUE }
        } else {
            null
        }
        val voltage = if (intent.hasExtra(BatteryManager.EXTRA_VOLTAGE)) {
            intent.getIntExtra(BatteryManager.EXTRA_VOLTAGE, Int.MIN_VALUE).takeIf { it != Int.MIN_VALUE }
        } else {
            null
        }
        val tech = intent.getStringExtra(BatteryManager.EXTRA_TECHNOLOGY)
        val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1).takeIf { it >= 0 }
        val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1).takeIf { it > 0 }
        val plugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1).takeIf { it >= 0 }
        return EnvironmentAnalyzers.assessBatteryProfile(present, temp, voltage, tech, level, scale, plugged)
    }

    private fun checkTelephonyBasic(): EnvCheckResult {
        val title = "基础运营商与通信能力（无权限）"
        val impl = "TelephonyManager 公开无权限字段（networkOperatorName / simOperatorName）"
        val tm = try {
            context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        } catch (_: Throwable) {
            null
        }
        if (tm == null) {
            return EnvCheckResult(
                id = EnvCheckIds.TELEPHONY_BASIC,
                title = title,
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.WEAK,
                evidence = "无法获取 TelephonyManager。",
                implementation = impl
            )
        }
        val netOp = runCatching { tm.networkOperatorName }.getOrNull().orEmpty()
        val simOp = runCatching { tm.simOperatorName }.getOrNull().orEmpty()
        val phoneType = runCatching { tm.phoneType }.getOrDefault(TelephonyManager.PHONE_TYPE_NONE)
        val hit = netOp.equals("Android", ignoreCase = true) || simOp.equals("Android", ignoreCase = true)
        return EnvCheckResult(
            id = EnvCheckIds.TELEPHONY_BASIC,
            title = title,
            status = if (hit) EnvCheckStatus.HIT else EnvCheckStatus.CLEAR,
            strength = EnvCheckStrength.MEDIUM,
            evidence = "网络运营商=${netOp.ifEmpty { "空" }} · SIM 运营商=${simOp.ifEmpty { "空" }} · phoneType=$phoneType。" +
                if (hit) {
                    "运营商名为 \"Android\" 是 AOSP 模拟器的经典特征。"
                } else {
                    "未发现模拟运营商名称（更多电话/SIM/基带细节需在增强模式下授权检测）。"
                },
            implementation = impl
        )
    }

    private fun checkEmulatorPackages(): EnvCheckResult {
        val title = "模拟器组件与多开 / 虚拟机应用包名"
        val impl = "PackageManager + <queries> 声明（无需 QUERY_ALL_PACKAGES）"
        val pm = context.packageManager
        val found = ArrayList<String>()
        EmulatorSignatures.EMULATOR_AND_VIRTUAL_APP_PACKAGES.forEach { pkg ->
            try {
                pm.getPackageInfo(pkg, 0)
                found += pkg
            } catch (_: PackageManager.NameNotFoundException) {
            } catch (_: Throwable) {
            }
        }
        return EnvCheckResult(
            id = EnvCheckIds.EMULATOR_PACKAGES,
            title = title,
            status = if (found.isNotEmpty()) EnvCheckStatus.HIT else EnvCheckStatus.CLEAR,
            strength = EnvCheckStrength.MEDIUM,
            evidence = if (found.isNotEmpty()) {
                "发现已安装的模拟器/虚拟机/多开组件：${found.joinToString("、")}。"
            } else {
                "未发现列表中的 ${EmulatorSignatures.EMULATOR_AND_VIRTUAL_APP_PACKAGES.size} 个常见模拟器与多开容器包名。"
            },
            implementation = impl
        )
    }

    private fun checkVirtualAppContainer(): EnvCheckResult {
        val filesPath = runCatching { context.filesDir.absolutePath }.getOrDefault("")
        val mapsText = readText("/proc/self/maps")
        return EnvironmentAnalyzers.assessVirtualAppContainer(filesPath, context.packageName, mapsText)
    }

    // ---------------------------------------------------------------------
    // 增强模式检查项（严格检查权限后再访问受保护 API）
    // ---------------------------------------------------------------------

    @SuppressLint("MissingPermission", "HardwareIds")
    private fun checkEnhancedTelephony(): EnvCheckResult {
        val granted = isGranted(EnhancedPermissions.READ_PHONE_STATE)
        if (!granted) {
            return EnvironmentAnalyzers.assessEnhancedTelephony(
                permissionGranted = false,
                line1Number = null, voiceMailNumber = null, simOperator = null,
                simOperatorName = null, networkOperatorName = null, deviceId = null,
                simSerial = null, activeModemCount = null
            )
        }
        val tm = runCatching {
            context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        }.getOrNull()
        val line1 = runCatching { @Suppress("DEPRECATION") tm?.line1Number }.getOrNull()
        val voiceMail = runCatching { tm?.voiceMailNumber }.getOrNull()
        val simOp = runCatching { tm?.simOperator }.getOrNull()
        val simOpName = runCatching { tm?.simOperatorName }.getOrNull()
        val netOpName = runCatching { tm?.networkOperatorName }.getOrNull()
        val deviceId = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            runCatching { @Suppress("DEPRECATION") tm?.deviceId }.getOrNull()
        } else {
            null
        }
        val simSerial = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            runCatching { @Suppress("DEPRECATION") tm?.simSerialNumber }.getOrNull()
        } else {
            null
        }
        val modemCount = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching { tm?.activeModemCount }.getOrNull()
        } else {
            null
        }
        return EnvironmentAnalyzers.assessEnhancedTelephony(
            permissionGranted = true,
            line1Number = line1,
            voiceMailNumber = voiceMail,
            simOperator = simOp,
            simOperatorName = simOpName,
            networkOperatorName = netOpName,
            deviceId = deviceId,
            simSerial = simSerial,
            activeModemCount = modemCount
        )
    }

    @SuppressLint("MissingPermission")
    private fun checkEnhancedLocationAndWifi(): EnvCheckResult {
        val granted = isGranted(EnhancedPermissions.ACCESS_FINE_LOCATION)
        if (!granted) {
            return EnvironmentAnalyzers.assessEnhancedLocationAndWifi(
                permissionGranted = false,
                wifiSsid = null, cellInfoCount = null,
                isMockLocation = null, lastLat = null, lastLon = null
            )
        }

        val wifiSsid = runCatching {
            if (isGranted(EnhancedPermissions.ACCESS_WIFI_STATE)) {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                @Suppress("DEPRECATION")
                wm?.connectionInfo?.ssid?.takeUnless { it == "<unknown ssid>" }
            } else {
                null
            }
        }.getOrNull()

        val cellCount = runCatching {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            tm?.allCellInfo?.size
        }.getOrNull()

        val lastLoc: Location? = runCatching {
            val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
            val providers = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER, LocationManager.PASSIVE_PROVIDER)
            providers.mapNotNull { p -> runCatching { lm?.getLastKnownLocation(p) }.getOrNull() }
                .maxByOrNull { it.time }
        }.getOrNull()

        val isMock = lastLoc?.let { loc ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                loc.isMock
            } else {
                @Suppress("DEPRECATION")
                loc.isFromMockProvider
            }
        }

        return EnvironmentAnalyzers.assessEnhancedLocationAndWifi(
            permissionGranted = true,
            wifiSsid = wifiSsid,
            cellInfoCount = cellCount,
            isMockLocation = isMock,
            lastLat = lastLoc?.latitude,
            lastLon = lastLoc?.longitude
        )
    }

    @SuppressLint("MissingPermission")
    private fun checkEnhancedBluetooth(): EnvCheckResult {
        val needsRuntime = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
        val granted = !needsRuntime || isGranted(EnhancedPermissions.BLUETOOTH_CONNECT)
        if (!granted) {
            return EnvironmentAnalyzers.assessEnhancedBluetooth(
                permissionGranted = false,
                hasAdapter = false,
                adapterName = null,
                bleSupported = false
            )
        }
        val bm = runCatching {
            context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        }.getOrNull()
        val adapter = runCatching { bm?.adapter }.getOrNull()
        val adapterName = runCatching { adapter?.name }.getOrNull()
        val ble = runCatching {
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)
        }.getOrDefault(false)

        return EnvironmentAnalyzers.assessEnhancedBluetooth(
            permissionGranted = true,
            hasAdapter = adapter != null,
            adapterName = adapterName,
            bleSupported = ble
        )
    }

    private fun isGranted(permission: String): Boolean =
        ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED

    /** v1.7.0：代理 / VPN 网络环境（读系统属性 + 网卡名，不联网、无权限）。 */
    private fun checkVpnProxy(): EnvCheckResult {
        val probe = ExtendedEnvironmentProbe(context)
        val assessment = VpnProxyClassifier.assess(probe.proxyHost(), probe.vpnInterfaces())
        return EnvCheckResult(
            id = EnvCheckIds.VPN_PROXY,
            title = "代理 / VPN 网络环境",
            status = if (assessment.hit) EnvCheckStatus.HIT else EnvCheckStatus.CLEAR,
            strength = EnvCheckStrength.WEAK,
            evidence = assessment.title + "。" + assessment.detail,
            implementation = "System.getProperty(http.proxyHost) + NetworkInterface（对标 checkHttpProxy/VpnProxyStatus）"
        )
    }

    /** v1.7.0：是否有应用正在录音（Android 10+ 多数返回空，如实标注）。 */
    private fun checkAudioRecording(): EnvCheckResult {
        val count = ExtendedEnvironmentProbe(context).activeRecordingCount()
        return when {
            count == null -> EnvCheckResult(
                id = EnvCheckIds.AUDIO_RECORDING,
                title = "当前是否有应用在录音",
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "取不到 AudioManager 或调用失败，本项未执行，不能当作「未发现」。",
                implementation = "AudioManager.getActiveRecordingConfigurations()（对标 checkActiveAudioRecording）"
            )
            count == 0 -> EnvCheckResult(
                id = EnvCheckIds.AUDIO_RECORDING,
                title = "当前是否有应用在录音",
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "系统返回的活动中录音配置为 0 个。注意：Android 10 及以上多数情况下普通应用只会拿到空列表，" +
                    "因此「0 个」不等于「确实没有应用在录音」。",
                implementation = "AudioManager.getActiveRecordingConfigurations()"
            )
            else -> EnvCheckResult(
                id = EnvCheckIds.AUDIO_RECORDING,
                title = "当前是否有应用在录音",
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.WEAK,
                evidence = "系统返回 " + count + " 个活动中录音配置。这属于中性事实（语音通话、录音机、会议软件都会触发）。",
                implementation = "AudioManager.getActiveRecordingConfigurations()"
            )
        }
    }

    private fun readText(path: String): String? = try {
        val file = File(path)
        if (file.exists() && file.canRead()) file.readText() else null
    } catch (t: Throwable) {
        Log.d(TAG, "读取 $path 失败：${t.javaClass.simpleName}")
        null
    }

    private companion object {
        const val TAG = "EnvironmentDetector"
    }
}
