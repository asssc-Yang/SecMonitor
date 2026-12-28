package com.dsh.secmonitor.core

import kotlin.math.abs

/**
 * 虚拟化环境（虚拟机 / 模拟器 / 多开容器）深度检测的纯逻辑分析器集合。
 *
 * 全部与 Android Framework 解耦，便于 JVM 单元测试直接验证边界与阈值。
 */
object EnvironmentAnalyzers {

    /** 词边界匹配：防止 knox 误命中 nox、candy/sandy 误命中 andy。 */
    fun matchesBuildValue(value: String): List<String> {
        val lower = value.lowercase()
        if (lower.isBlank()) return emptyList()
        val matched = ArrayList<String>()
        EmulatorSignatures.BUILD_KEYWORDS.forEach { kw ->
            if (lower.contains(kw)) matched += kw
        }
        val tokens = lower.split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }.toSet()
        EmulatorSignatures.BUILD_TOKEN_KEYWORDS.forEach { kw ->
            if (kw in tokens) matched += kw
        }
        return matched.distinct()
    }

    // ---------------------------------------------------------------------
    // 1. OpenGL / GPU 渲染器分析
    // ---------------------------------------------------------------------

    fun assessGpuRenderer(renderer: String?, vendor: String?, version: String?): EnvCheckResult {
        val title = "OpenGL / GPU 渲染器特征"
        val impl = "EGL14 离屏上下文读取 GL_RENDERER / GL_VENDOR（无需权限）"
        if (renderer.isNullOrBlank() && vendor.isNullOrBlank()) {
            return EnvCheckResult(
                id = EnvCheckIds.GPU_RENDERER,
                title = title,
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.STRONG,
                evidence = "无法创建 EGL 离屏上下文读取 GPU 信息，本项未执行。",
                implementation = impl
            )
        }

        val combined = listOfNotNull(renderer, vendor, version).joinToString(" | ")
        val lower = combined.lowercase()
        val strongHits = EmulatorSignatures.GPU_STRONG_KEYWORDS.filter { lower.contains(it) }
        val mediumHits = EmulatorSignatures.GPU_MEDIUM_KEYWORDS.filter { lower.contains(it) }

        return when {
            strongHits.isNotEmpty() -> EnvCheckResult(
                id = EnvCheckIds.GPU_RENDERER,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.STRONG,
                evidence = "GPU 渲染器命中软件渲染/模拟器特征（${strongHits.joinToString("、")}）。原始值：$combined",
                implementation = impl
            )
            mediumHits.isNotEmpty() -> EnvCheckResult(
                id = EnvCheckIds.GPU_RENDERER,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "GPU 渲染器出现桌面/虚拟化显卡特征（${mediumHits.joinToString("、")}），常见于模拟器 GPU 透传或云手机。原始值：$combined",
                implementation = impl
            )
            else -> EnvCheckResult(
                id = EnvCheckIds.GPU_RENDERER,
                title = title,
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.STRONG,
                evidence = "GPU 渲染器与常见移动端硬件一致。原始值：$combined",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 2. 系统属性中的虚拟化痕迹（getprop）
    // ---------------------------------------------------------------------

    fun assessQemuProperties(props: Map<String, String>): EnvCheckResult {
        val title = "系统属性虚拟化痕迹（getprop）"
        val impl = "批量解析 getprop 中的虚拟化 / QEMU / 二进制转译属性（无需权限）"
        if (props.isEmpty()) {
            return EnvCheckResult(
                id = EnvCheckIds.QEMU_PROPS,
                title = title,
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.STRONG,
                evidence = "无法通过 getprop 读取系统属性，本项未执行。",
                implementation = impl
            )
        }

        val strongHits = ArrayList<String>()
        val mediumHits = ArrayList<String>()
        val observed = ArrayList<String>()

        fun prop(key: String): String? {
            val v = props[key]?.trim()
            if (!v.isNullOrEmpty()) observed += "$key=$v"
            return v
        }

        if (prop("ro.kernel.qemu") == "1") strongHits += "ro.kernel.qemu=1"
        if (prop("ro.boot.qemu") == "1") strongHits += "ro.boot.qemu=1"
        if (prop("ro.hardware.virtual_device") == "1") strongHits += "ro.hardware.virtual_device=1"
        if (!prop("ro.kernel.android.qemud").isNullOrEmpty()) strongHits += "ro.kernel.android.qemud 已设置"
        if (!prop("ro.kernel.qemu.gles").isNullOrEmpty()) strongHits += "ro.kernel.qemu.gles 已设置"

        listOf(
            "init.svc.qemud", "init.svc.qemu-props", "init.svc.goldfish-setup",
            "init.svc.goldfish-logcat", "init.svc.ranchu-setup", "init.svc.ranchu-net",
            "init.svc.nox-prop", "init.svc.microvirtd", "init.svc.ldinit"
        ).forEach { svc ->
            val v = prop(svc)
            if (!v.isNullOrEmpty()) strongHits += "$svc=$v"
        }

        val bootHw = prop("ro.boot.hardware")?.lowercase()
        if (bootHw != null && listOf("goldfish", "ranchu", "cutf_cvm", "vbox86", "ttvm", "nox", "virtio").any { bootHw.contains(it) }) {
            strongHits += "ro.boot.hardware=$bootHw"
        }

        val egl = prop("ro.hardware.egl")?.lowercase()
        // 注意：Android 14+ 许多真机原生使用 ANGLE-on-Vulkan，因此不把 "angle" 当成模拟器特征
        if (egl != null && listOf("swiftshader", "emulation", "mesa", "goldfish", "ranchu").any { egl.contains(it) }) {
            strongHits += "ro.hardware.egl=$egl"
        }

        val audioPrimary = prop("ro.hardware.audio.primary")?.lowercase()
        if (audioPrimary != null && listOf("goldfish", "ranchu", "vbox").any { audioPrimary.contains(it) }) {
            strongHits += "ro.hardware.audio.primary=$audioPrimary"
        }

        val nativeBridge = prop("ro.dalvik.vm.native.bridge") ?: prop("persist.sys.nativebridge")
        if (nativeBridge != null && (nativeBridge.contains("houdini", true) || nativeBridge.contains("ndk_translation", true))) {
            strongHits += "检测到 ARM→x86 二进制转译层（native.bridge=$nativeBridge）"
        }

        val baseband = prop("gsm.version.baseband")
        if (baseband == "1.0.0.0") {
            mediumHits += "gsm.version.baseband=1.0.0.0（典型模拟器基带占位值）"
        }

        val gsmOp = prop("gsm.operator.alpha")
        if (gsmOp.equals("Android", ignoreCase = true)) {
            mediumHits += "gsm.operator.alpha=Android（典型模拟器虚拟运营商）"
        }

        val simOp = prop("gsm.sim.operator.alpha")
        if (simOp.equals("Android", ignoreCase = true)) {
            mediumHits += "gsm.sim.operator.alpha=Android"
        }

        return when {
            strongHits.isNotEmpty() -> EnvCheckResult(
                id = EnvCheckIds.QEMU_PROPS,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.STRONG,
                evidence = "命中虚拟化属性：" + (strongHits + mediumHits).joinToString("；"),
                implementation = impl
            )
            mediumHits.isNotEmpty() -> EnvCheckResult(
                id = EnvCheckIds.QEMU_PROPS,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "命中疑似模拟器属性：" + mediumHits.joinToString("；") +
                    (if (observed.isNotEmpty()) "。读数：${observed.take(6).joinToString(" · ")}" else ""),
                implementation = impl
            )
            else -> EnvCheckResult(
                id = EnvCheckIds.QEMU_PROPS,
                title = title,
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.STRONG,
                evidence = "未发现 QEMU / Ranchu / Goldfish / ARM 转译层等虚拟化属性" +
                    (if (observed.isNotEmpty()) "（已核查：${observed.take(5).joinToString(" · ")}）" else "") + "。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 3. 媒体编解码器硬件特征（MediaCodecList）
    // ---------------------------------------------------------------------

    private val SOFTWARE_CODEC_PREFIXES = listOf("c2.android.", "omx.google.", "omx.ffmpeg.")
    private val EMULATOR_CODEC_TOKENS = listOf("goldfish", "ranchu", "virtio", "vbox", "qemu", "bluestacks")

    fun assessMediaCodecs(codecNames: List<String>?): EnvCheckResult {
        val title = "媒体编解码器硬件特征（MediaCodec）"
        val impl = "MediaCodecList(ALL_CODECS)（公开 API，无需权限）"
        if (codecNames == null || codecNames.isEmpty()) {
            return EnvCheckResult(
                id = EnvCheckIds.MEDIA_CODECS,
                title = title,
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "无法获取系统编解码器列表，本项未执行。",
                implementation = impl
            )
        }

        val emuCodecs = codecNames.filter { name ->
            val l = name.lowercase()
            EMULATOR_CODEC_TOKENS.any { l.contains(it) }
        }
        val hardwareCodecs = codecNames.filter { name ->
            val l = name.lowercase()
            SOFTWARE_CODEC_PREFIXES.none { l.startsWith(it) } &&
                EMULATOR_CODEC_TOKENS.none { l.contains(it) }
        }

        return when {
            emuCodecs.isNotEmpty() -> EnvCheckResult(
                id = EnvCheckIds.MEDIA_CODECS,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.STRONG,
                evidence = "发现模拟器专用编解码器：${emuCodecs.take(5).joinToString("、")}（总计 ${codecNames.size} 个）。",
                implementation = impl
            )
            hardwareCodecs.isEmpty() -> EnvCheckResult(
                id = EnvCheckIds.MEDIA_CODECS,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "共 ${codecNames.size} 个编解码器，全部为纯软件实现（c2.android.* / OMX.google.*），缺少高通/联发科/麒麟/三星等芯片硬件编解码器；常见于虚拟机与模拟器。",
                implementation = impl
            )
            else -> EnvCheckResult(
                id = EnvCheckIds.MEDIA_CODECS,
                title = title,
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "共 ${codecNames.size} 个编解码器，其中包含 ${hardwareCodecs.size} 个非纯软解组件（如 ${hardwareCodecs.take(3).joinToString("、")}）。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 4. 输入设备列表特征（InputDevice）
    // ---------------------------------------------------------------------

    fun assessInputDevices(deviceNames: List<String>?): EnvCheckResult {
        val title = "系统输入设备特征（InputDevice）"
        val impl = "InputDevice.getDeviceIds()（公开 API，无需权限）"
        if (deviceNames == null) {
            return EnvCheckResult(
                id = EnvCheckIds.INPUT_DEVICES,
                title = title,
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "无法枚举系统输入设备，本项未执行。",
                implementation = impl
            )
        }

        val hits = ArrayList<String>()
        deviceNames.forEach { name ->
            val lower = name.lowercase()
            EmulatorSignatures.INPUT_DEVICE_KEYWORDS.forEach { kw ->
                if (lower.contains(kw)) {
                    hits += "$name（命中 $kw）"
                }
            }
        }
        val distinctHits = hits.distinct()
        val summary = if (deviceNames.isEmpty()) "无输入设备" else deviceNames.distinct().take(6).joinToString("、")

        return if (distinctHits.isNotEmpty()) {
            EnvCheckResult(
                id = EnvCheckIds.INPUT_DEVICES,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "发现虚拟化输入设备：${distinctHits.take(5).joinToString("；")}。已枚举设备（${deviceNames.size} 个）：$summary",
                implementation = impl
            )
        } else {
            EnvCheckResult(
                id = EnvCheckIds.INPUT_DEVICES,
                title = title,
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "已枚举 ${deviceNames.size} 个输入设备（$summary），未命中已知虚拟输入设备名称。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 5. 应用虚拟容器 / 多开空间检测（VirtualApp / 平行空间 / VMOS 等）
    // ---------------------------------------------------------------------

    fun assessVirtualAppContainer(
        filesDirPath: String,
        packageName: String,
        mapsText: String?
    ): EnvCheckResult {
        val title = "应用多开 / 虚拟容器环境检测"
        val impl = "核查私有目录路径结构与 /proc/self/maps 多开框架库（无需权限）"
        val hits = ArrayList<String>()

        // 正常路径应类似 /data/user/<uid>/<pkg>/files 或 /data/data/<pkg>/files
        val expectedPrefixes = listOf("/data/user/", "/data/data/", "/data/user_de/")
        val matchesStandardPrefix = expectedPrefixes.any { filesDirPath.startsWith(it) }
        val normalized = filesDirPath.trimEnd('/')

        val pkgOccurrences = Regex(Regex.escape(packageName)).findAll(normalized).count()
        if (pkgOccurrences > 1) {
            hits += "私有目录中包名出现 $pkgOccurrences 次（典型虚拟容器嵌套路径：$normalized）"
        }

        // 检查是否存在宿主多开包名嵌套：例如 /data/user/0/<host_pkg>/.../<our_pkg>/files
        if (matchesStandardPrefix && normalized.endsWith("/$packageName/files")) {
            val beforeOurPkg = normalized.removeSuffix("/$packageName/files")
            val segments = beforeOurPkg.split('/').filter { it.isNotEmpty() }
            // 标准：["data", "user", "0"] (3段) 或 ["data", "data"] (2段)
            val isStandardDepth = (segments.size == 2 && segments[0] == "data" && segments[1] == "data") ||
                (segments.size == 3 && segments[0] == "data" && (segments[1] == "user" || segments[1] == "user_de") && segments[2].all { it.isDigit() })
            if (!isStandardDepth) {
                hits += "私有目录层级异常（非标准 /data/user/0/<包名>/files，实际：$normalized）"
            }
        } else if (filesDirPath.isNotEmpty() && !matchesStandardPrefix) {
            hits += "私有目录根路径异常：$normalized"
        }

        if (!mapsText.isNullOrBlank()) {
            val lowerMaps = mapsText.lowercase()
            EmulatorSignatures.VIRTUAL_CONTAINER_MAP_KEYWORDS.forEach { kw ->
                if (lowerMaps.contains(kw)) {
                    hits += "/proc/self/maps 命中虚拟容器库：$kw"
                }
            }
        }

        return if (hits.isNotEmpty()) {
            EnvCheckResult(
                id = EnvCheckIds.VIRTUAL_APP_CONTAINER,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.STRONG,
                evidence = hits.distinct().joinToString("；"),
                implementation = impl
            )
        } else {
            EnvCheckResult(
                id = EnvCheckIds.VIRTUAL_APP_CONTAINER,
                title = title,
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.STRONG,
                evidence = "私有目录路径结构正常（$normalized），且未在内存映射中发现已知多开/虚拟容器库。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 6. 电池与供电特征（保守判定，避免真机充电误报）
    // ---------------------------------------------------------------------

    fun assessBatteryProfile(
        present: Boolean?,
        temperatureTenthsC: Int?,
        voltageMv: Int?,
        technology: String?,
        level: Int?,
        scale: Int?,
        plugged: Int?
    ): EnvCheckResult {
        val title = "电池与供电硬件特征"
        val impl = "读取系统粘性广播 ACTION_BATTERY_CHANGED（无需权限）"
        if (temperatureTenthsC == null && voltageMv == null && level == null) {
            return EnvCheckResult(
                id = EnvCheckIds.BATTERY_PROFILE,
                title = title,
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.WEAK,
                evidence = "无法读取系统电池状态广播，本项未执行。",
                implementation = impl
            )
        }

        val anomalies = ArrayList<String>()
        if (present == false) {
            anomalies += "电池在位标志为 false（无实体电池）"
        }
        if (voltageMv != null && (voltageMv <= 0 || voltageMv >= 9000)) {
            anomalies += "电池电压异常（${voltageMv}mV，真机锂电通常在 3200–4500mV）"
        }
        if (temperatureTenthsC != null && temperatureTenthsC == 0) {
            anomalies += "电池温度读数为 0.0°C（常见于模拟虚拟电池）"
        }
        if (technology.isNullOrBlank() || technology.equals("unknown", ignoreCase = true)) {
            if (voltageMv == null || voltageMv <= 0 || temperatureTenthsC == 0) {
                anomalies += "电池技术字段为空/Unknown 且读数异常"
            }
        }

        val tempStr = temperatureTenthsC?.let { String.format("%.1f°C", it / 10.0) } ?: "未知"
        val summary = "电量=${level ?: "?"}/${scale ?: "?"} · 电压=${voltageMv ?: "?"}mV · " +
            "温度=$tempStr · 技术=${technology?.ifBlank { "空" } ?: "未知"} · 在位=${present ?: "未知"}" +
            (if (plugged != null && plugged > 0) " · 充电中" else "")

        return if (anomalies.isNotEmpty()) {
            EnvCheckResult(
                id = EnvCheckIds.BATTERY_PROFILE,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = if (anomalies.size >= 2) EnvCheckStrength.MEDIUM else EnvCheckStrength.WEAK,
                evidence = "发现模拟电池迹象：${anomalies.joinToString("；")}。读数：$summary",
                implementation = impl
            )
        } else {
            EnvCheckResult(
                id = EnvCheckIds.BATTERY_PROFILE,
                title = title,
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.WEAK,
                evidence = "电池读数处于常规范围（$summary）。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 7. 增强模式：动态传感器采样与静止方差检测
    // ---------------------------------------------------------------------

    fun assessSensorDynamics(
        accelSamples: List<FloatArray>,
        gyroSamples: List<FloatArray>,
        hasAccelSensor: Boolean,
        hasGyroSensor: Boolean
    ): EnvCheckResult {
        val title = "【增强】动态传感器采样与抖动特征"
        val impl = "增强模式：实时采样加速度计 / 陀螺仪并检测零抖动虚拟值"
        if (!hasAccelSensor && !hasGyroSensor) {
            return EnvCheckResult(
                id = EnvCheckIds.ENHANCED_SENSOR_SAMPLING,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.STRONG,
                evidence = "设备既没有加速度计也没有陀螺仪，无法进行动态物理传感器采样。",
                implementation = impl,
                enhancedOnly = true
            )
        }

        val hits = ArrayList<String>()
        val notes = ArrayList<String>()

        if (hasAccelSensor) {
            notes += "加速度计采样 ${accelSamples.size} 帧"
            if (accelSamples.isEmpty()) {
                hits += "系统声明有加速度计，但实时采样未收到任何数据回调"
            } else if (accelSamples.size >= 4 && isCompletelyFrozen(accelSamples)) {
                val first = accelSamples.first()
                hits += String.format(
                    "加速度计 %d 帧读数完全静止零抖动（恒为 %.3f, %.3f, %.3f），真机 MEMS 芯片通常存在微弱热噪声",
                    accelSamples.size, first[0], first[1], first[2]
                )
            }
        }

        if (hasGyroSensor) {
            notes += "陀螺仪采样 ${gyroSamples.size} 帧"
            if (gyroSamples.isEmpty()) {
                hits += "系统声明有陀螺仪，但实时采样未收到任何数据回调"
            } else if (gyroSamples.size >= 4 && isCompletelyFrozen(gyroSamples)) {
                val first = gyroSamples.first()
                hits += String.format(
                    "陀螺仪 %d 帧读数完全静止零抖动（恒为 %.4f, %.4f, %.4f）",
                    gyroSamples.size, first[0], first[1], first[2]
                )
            }
        }

        return if (hits.isNotEmpty()) {
            EnvCheckResult(
                id = EnvCheckIds.ENHANCED_SENSOR_SAMPLING,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = hits.joinToString("；") + "（${notes.joinToString(" · ")}）。注意：放在绝对静止桌面的极少数低精度传感器偶发重复帧，故本项记为中等证据。",
                implementation = impl,
                enhancedOnly = true
            )
        } else {
            EnvCheckResult(
                id = EnvCheckIds.ENHANCED_SENSOR_SAMPLING,
                title = title,
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "实时传感器采样存在正常的微弱物理抖动（${notes.joinToString(" · ")}）。",
                implementation = impl,
                enhancedOnly = true
            )
        }
    }

    private fun isCompletelyFrozen(samples: List<FloatArray>): Boolean {
        if (samples.size < 2) return false
        val base = samples.first()
        if (base.size < 3) return false
        return samples.all { s ->
            s.size >= 3 && s[0] == base[0] && s[1] == base[1] && s[2] == base[2]
        }
    }

    // ---------------------------------------------------------------------
    // 8. 增强模式：电话 / SIM / 调制解调器深度检测（需 READ_PHONE_STATE）
    // ---------------------------------------------------------------------

    fun assessEnhancedTelephony(
        permissionGranted: Boolean,
        line1Number: String?,
        voiceMailNumber: String?,
        simOperator: String?,
        simOperatorName: String?,
        networkOperatorName: String?,
        deviceId: String?,
        simSerial: String?,
        activeModemCount: Int?
    ): EnvCheckResult {
        val title = "【增强】电话 / SIM / 基带模拟特征"
        val impl = "增强模式：TelephonyManager（需 READ_PHONE_STATE 权限）"
        if (!permissionGranted) {
            return EnvCheckResult(
                id = EnvCheckIds.ENHANCED_TELEPHONY,
                title = title,
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.STRONG,
                evidence = "尚未授予「读取手机状态（READ_PHONE_STATE）」权限，本项未执行（绝不默认申请）。可在上方点击「申请增强检测所需权限」。",
                implementation = impl,
                enhancedOnly = true
            )
        }

        val strongHits = ArrayList<String>()
        val mediumHits = ArrayList<String>()

        val cleanLine1 = line1Number?.filter { it.isDigit() }.orEmpty()
        if (cleanLine1.isNotEmpty() && EmulatorSignatures.EMULATOR_PHONE_NUMBERS.any { cleanLine1.endsWith(it) }) {
            strongHits += "本机号码命中 Android 模拟器默认测试号段（1555521xxxx）"
        }

        val cleanVm = voiceMailNumber?.filter { it.isDigit() }.orEmpty()
        if (cleanVm.endsWith("15552175049")) {
            strongHits += "语音信箱号码命中模拟器默认值（15552175049）"
        }

        if (!deviceId.isNullOrBlank() && (deviceId.all { it == '0' } || deviceId == "012345678912345")) {
            strongHits += "设备标识（DeviceId）为全 0 或固定模拟器测试值"
        }

        if (!simSerial.isNullOrBlank() && simSerial == "89014103211118510720") {
            strongHits += "SIM 序列号命中 AOSP 模拟器默认值"
        }

        if (simOperatorName.equals("Android", true) || networkOperatorName.equals("Android", true)) {
            mediumHits += "运营商名称为 Android（典型虚拟运营商）"
        }
        if (simOperator == "310260" && (simOperatorName.equals("Android", true) || cleanLine1.startsWith("1555521"))) {
            mediumHits += "SIM MCC/MNC 为 310260 且与模拟特征吻合"
        }
        if (activeModemCount != null && activeModemCount == 0) {
            mediumHits += "活跃调制解调器数量为 0（无蜂窝基带，平板或模拟器常见）"
        }

        val meta = "运营商=${networkOperatorName?.ifBlank { "无" } ?: "无"} · " +
            "SIM=${simOperatorName?.ifBlank { "无" } ?: "无"}（${simOperator?.ifBlank { "-" } ?: "-"}）" +
            (activeModemCount?.let { " · 调制解调器数=$it" } ?: "")

        return when {
            strongHits.isNotEmpty() -> EnvCheckResult(
                id = EnvCheckIds.ENHANCED_TELEPHONY,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.STRONG,
                evidence = strongHits.joinToString("；") +
                    (if (mediumHits.isNotEmpty()) "；${mediumHits.joinToString("；")}" else "") + "。（$meta）",
                implementation = impl,
                enhancedOnly = true
            )
            mediumHits.isNotEmpty() -> EnvCheckResult(
                id = EnvCheckIds.ENHANCED_TELEPHONY,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = mediumHits.joinToString("；") + "。（$meta）",
                implementation = impl,
                enhancedOnly = true
            )
            else -> EnvCheckResult(
                id = EnvCheckIds.ENHANCED_TELEPHONY,
                title = title,
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.STRONG,
                evidence = "未命中模拟器默认号码/语音信箱/虚拟运营商特征（$meta；本应用不保存原始号码）。",
                implementation = impl,
                enhancedOnly = true
            )
        }
    }

    // ---------------------------------------------------------------------
    // 9. 增强模式：基站 / 虚拟 Wi-Fi / 模拟定位检测（需 ACCESS_FINE_LOCATION）
    // ---------------------------------------------------------------------

    fun assessEnhancedLocationAndWifi(
        permissionGranted: Boolean,
        wifiSsid: String?,
        cellInfoCount: Int?,
        isMockLocation: Boolean?,
        lastLat: Double?,
        lastLon: Double?
    ): EnvCheckResult {
        val title = "【增强】虚拟 Wi-Fi / 蜂窝基站 / 模拟定位特征"
        val impl = "增强模式：WifiManager + TelephonyManager.allCellInfo + LocationManager（需 ACCESS_FINE_LOCATION 权限）"
        if (!permissionGranted) {
            return EnvCheckResult(
                id = EnvCheckIds.ENHANCED_LOCATION_CELL_WIFI,
                title = title,
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.STRONG,
                evidence = "尚未授予「精确定位（ACCESS_FINE_LOCATION）」权限，本项未执行（绝不默认申请）。可在上方点击「申请增强检测所需权限」。",
                implementation = impl,
                enhancedOnly = true
            )
        }

        val strongHits = ArrayList<String>()
        val mediumHits = ArrayList<String>()

        val cleanSsid = wifiSsid?.trim()?.trim('"').orEmpty()
        if (cleanSsid.isNotEmpty() && EmulatorSignatures.EMULATOR_WIFI_SSIDS.any { cleanSsid.equals(it, ignoreCase = true) }) {
            strongHits += "当前 Wi-Fi SSID 为模拟器典型虚拟热网：$cleanSsid"
        }

        if (isMockLocation == true) {
            mediumHits += "最近一次定位记录带有「模拟定位（Mock Location）」标记"
        }

        // Googleplex 默认模拟器坐标：37.4219983, -122.084
        if (lastLat != null && lastLon != null &&
            abs(lastLat - 37.422) < 0.01 && abs(lastLon - (-122.084)) < 0.01
        ) {
            mediumHits += String.format("最近一次定位命中 Android 模拟器默认坐标（%.4f, %.4f）", lastLat, lastLon)
        }

        val meta = "Wi-Fi=${cleanSsid.ifEmpty { "未连接/不可读" }} · 附近基站数=${cellInfoCount?.toString() ?: "不可读"}" +
            (if (isMockLocation != null) " · 模拟定位=$isMockLocation" else "")

        return when {
            strongHits.isNotEmpty() -> EnvCheckResult(
                id = EnvCheckIds.ENHANCED_LOCATION_CELL_WIFI,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.STRONG,
                evidence = (strongHits + mediumHits).joinToString("；") + "。（$meta）",
                implementation = impl,
                enhancedOnly = true
            )
            mediumHits.isNotEmpty() -> EnvCheckResult(
                id = EnvCheckIds.ENHANCED_LOCATION_CELL_WIFI,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = mediumHits.joinToString("；") + "。（$meta）",
                implementation = impl,
                enhancedOnly = true
            )
            else -> EnvCheckResult(
                id = EnvCheckIds.ENHANCED_LOCATION_CELL_WIFI,
                title = title,
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.STRONG,
                evidence = "未命中模拟器默认虚拟 Wi-Fi SSID 或默认模拟定位特征（$meta）。",
                implementation = impl,
                enhancedOnly = true
            )
        }
    }

    // ---------------------------------------------------------------------
    // 10. 增强模式：蓝牙硬件适配器检测（API 31+ 需 BLUETOOTH_CONNECT）
    // ---------------------------------------------------------------------

    fun assessEnhancedBluetooth(
        permissionGranted: Boolean,
        hasAdapter: Boolean,
        adapterName: String?,
        bleSupported: Boolean
    ): EnvCheckResult {
        val title = "【增强】蓝牙硬件适配器特征"
        val impl = "增强模式：BluetoothManager（Android 12+ 需 BLUETOOTH_CONNECT 权限）"
        if (!permissionGranted) {
            return EnvCheckResult(
                id = EnvCheckIds.ENHANCED_BLUETOOTH,
                title = title,
                status = EnvCheckStatus.UNAVAILABLE,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "尚未授予「附近设备 / 蓝牙（BLUETOOTH_CONNECT）」权限，本项未执行（绝不默认申请）。",
                implementation = impl,
                enhancedOnly = true
            )
        }

        if (!hasAdapter) {
            return EnvCheckResult(
                id = EnvCheckIds.ENHANCED_BLUETOOTH,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "系统未提供蓝牙硬件适配器（BluetoothAdapter == null），常见于虚拟机、模拟器或云手机。",
                implementation = impl,
                enhancedOnly = true
            )
        }

        val lowerName = adapterName?.lowercase().orEmpty()
        val virtualHit = listOf("qemu", "goldfish", "ranchu", "virtual", "vbox", "vmware", "emulator", "cuttlefish")
            .firstOrNull { lowerName.contains(it) }

        return if (virtualHit != null) {
            EnvCheckResult(
                id = EnvCheckIds.ENHANCED_BLUETOOTH,
                title = title,
                status = EnvCheckStatus.HIT,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "蓝牙适配器名称命中虚拟化关键词（$virtualHit）：名称=${adapterName ?: "空"} · BLE=${if (bleSupported) "支持" else "不支持"}。",
                implementation = impl,
                enhancedOnly = true
            )
        } else {
            EnvCheckResult(
                id = EnvCheckIds.ENHANCED_BLUETOOTH,
                title = title,
                status = EnvCheckStatus.CLEAR,
                strength = EnvCheckStrength.MEDIUM,
                evidence = "检测到实体/标准蓝牙适配器（名称=${adapterName?.ifBlank { "未命名" } ?: "未命名"} · BLE=${if (bleSupported) "支持" else "不支持"}）。",
                implementation = impl,
                enhancedOnly = true
            )
        }
    }
}
