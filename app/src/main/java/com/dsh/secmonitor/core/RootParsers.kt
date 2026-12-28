package com.dsh.secmonitor.core

/**
 * Root / KernelSU / Xposed / LSPosed / Zygisk / Hook 深度检测的纯逻辑解析器集合。
 *
 * 所有方法均不依赖 Android Framework，可在 JVM 单元测试中直接验证：
 * - getprop 批量输出解析
 * - /proc/version 内核版本与 KernelSU / 第三方编译内核识别
 * - SELinux 状态判定
 * - /proc/self/maps 注入、Hook 模块及异常 memfd / (deleted) 可执行映射扫描
 * - /proc/self/smaps 核心系统库（libart.so / libc.so / libandroid_runtime.so）r-xp 代码段脏页（Inline Hook / Zygisk / LSPosed）检测
 * - /proc/self/mountinfo & /proc/self/mounts 深度扫描（KernelSU `KSU` 源、子路径 OverlayFS、loop 镜像、/data/adb 绑定挂载）
 * - 系统安全属性细粒度核查
 * - /proc/self/status TracerPid 解析
 * - Frida 线程与端口特征扫描
 * - /proc/self/fd 打开文件描述符符号链接扫描
 * - 增强模式主动 su 探测结果判定
 */
object RootParsers {

    /** 解析 `getprop` 标准输出：`[key]: [value]`。 */
    fun parseGetpropOutput(text: String): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        text.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (!line.startsWith("[")) return@forEach
            val sep = line.indexOf("]: [")
            if (sep <= 1 || !line.endsWith("]")) return@forEach
            val key = line.substring(1, sep)
            val value = line.substring(sep + 4, line.length - 1)
            if (key.isNotEmpty()) {
                result[key] = value
            }
        }
        return result
    }

    // ---------------------------------------------------------------------
    // 1. 内核版本与构建来源（/proc/version — 检测 KernelSU / SukiSU / APatch / 第三方内核）
    // ---------------------------------------------------------------------

    private val KERNEL_STRONG_TOKENS = listOf(
        "kernelsu" to "KernelSU 内核标记",
        "sukisu" to "SukiSU 内核标记",
        "wildksu" to "WildKSU 内核标记",
        "ksunext" to "KernelSU-Next 内核标记",
        "apatch" to "APatch 内核标记",
        "magisk" to "Magisk 内核标记",
        "nethunter" to "Kali NetHunter 内核",
        "-dirty" to "内核源码树含 -dirty 未提交修改标记"
    )

    private val KERNEL_STRONG_WORD_TOKENS = listOf(
        "ksu" to "KSU（KernelSU 简写）"
    )

    private val KERNEL_THIRD_PARTY_BUILDERS = listOf(
        "runner@" to "GitHub Actions CI 构建（runner@，常见于第三方/KernelSU 预编译 GKI 内核）",
        "github" to "GitHub 自动化构建标记",
        "circleci" to "CircleCI 自动化构建标记",
        "gitlab" to "GitLab CI 自动化构建标记",
        "ubuntu@" to "个人 Ubuntu 环境编译",
        "root@" to "root 用户编译内核",
        "archlinux" to "ArchLinux 环境编译",
        "kali" to "Kali 环境编译",
        "codespace" to "Codespace 环境编译"
    )

    fun assessKernelVersion(procVersion: String?, unameRelease: String? = null): RootCheckResult {
        val title = "内核版本与构建来源（/proc/version）"
        val impl = "读取 /proc/version 与 Os.uname()（公开可读，无需权限）"
        val raw = listOfNotNull(procVersion?.trim()?.ifEmpty { null }, unameRelease?.trim()?.ifEmpty { null })
            .distinct()
            .joinToString(" | ")
        if (raw.isEmpty()) {
            return RootCheckResult(
                id = RootCheckIds.KERNEL_VERSION,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "无法读取 /proc/version 或 uname 信息，本项未执行。",
                implementation = impl
            )
        }

        val lower = raw.lowercase()
        val words = lower.split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }.toSet()
        val strongHits = ArrayList<String>()
        val mediumHits = ArrayList<String>()

        KERNEL_STRONG_TOKENS.forEach { (tok, label) ->
            if (lower.contains(tok)) strongHits += "$label（命中 $tok）"
        }
        KERNEL_STRONG_WORD_TOKENS.forEach { (tok, label) ->
            if (tok in words) strongHits += "$label（命中独立词 $tok）"
        }
        KERNEL_THIRD_PARTY_BUILDERS.forEach { (tok, label) ->
            if (lower.contains(tok)) mediumHits += label
        }

        val snippet = raw.take(180)
        return when {
            strongHits.isNotEmpty() -> RootCheckResult(
                id = RootCheckIds.KERNEL_VERSION,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "内核版本命中 Root/自定义内核特征：${strongHits.joinToString("；")}。原始值：$snippet",
                implementation = impl
            )
            mediumHits.isNotEmpty() -> RootCheckResult(
                id = RootCheckIds.KERNEL_VERSION,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.MEDIUM,
                evidence = "内核构建者疑似非厂商原厂：${mediumHits.joinToString("；")}。原始值：$snippet",
                implementation = impl
            )
            else -> RootCheckResult(
                id = RootCheckIds.KERNEL_VERSION,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.MEDIUM,
                evidence = "内核版本字符串未包含已知 KernelSU / APatch / 第三方 CI 编译特征（注意：LKM 模式或伪装版本字符串的 KernelSU 可绕过本项）。原始值：$snippet",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 2. SELinux 状态
    // ---------------------------------------------------------------------

    fun assessSelinux(enforceFileContent: String?, getenforceOutput: String?): RootCheckResult {
        val title = "SELinux 强制访问控制状态"
        val impl = "读取 /sys/fs/selinux/enforce 与 getenforce（无需权限）"
        val fileVal = enforceFileContent?.trim()
        val cmdVal = getenforceOutput?.trim()

        val mode: String?
        val source: String
        when {
            fileVal == "1" -> {
                mode = "Enforcing"
                source = "/sys/fs/selinux/enforce=1"
            }
            fileVal == "0" -> {
                mode = "Permissive"
                source = "/sys/fs/selinux/enforce=0"
            }
            cmdVal.equals("Enforcing", ignoreCase = true) -> {
                mode = "Enforcing"
                source = "getenforce=$cmdVal"
            }
            cmdVal.equals("Permissive", ignoreCase = true) -> {
                mode = "Permissive"
                source = "getenforce=$cmdVal"
            }
            cmdVal.equals("Disabled", ignoreCase = true) -> {
                mode = "Disabled"
                source = "getenforce=$cmdVal"
            }
            else -> {
                mode = null
                source = "均不可读或受 SELinux 策略限制"
            }
        }

        return when (mode) {
            "Permissive", "Disabled" -> RootCheckResult(
                id = RootCheckIds.SELINUX_STATUS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "SELinux 处于非强制模式（$mode · 来源：$source）。正式零售版 Android 强制要求 SELinux 为 Enforcing；Permissive / Disabled 常见于已 root 或自定义内核设备。",
                implementation = impl
            )
            "Enforcing" -> RootCheckResult(
                id = RootCheckIds.SELINUX_STATUS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "SELinux 处于 Enforcing 强制模式（来源：$source）。",
                implementation = impl
            )
            else -> RootCheckResult(
                id = RootCheckIds.SELINUX_STATUS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "无法读取 SELinux 状态（$source）。Android 8+ 默认禁止普通应用直接读取 enforce 节点，本项按「无法检查」记录。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 3. /proc/self/maps 注入、Hook 模块与异常 memfd/(deleted) 可执行段扫描
    // ---------------------------------------------------------------------

    private val MAPS_SUSPICIOUS_TOKENS = listOf(
        "frida" to "Frida 动态插桩",
        "re.frida.server" to "Frida Server",
        "linjector" to "Frida 注入器",
        "xposed" to "Xposed 框架",
        "lsposed" to "LSPosed 框架",
        "lsplant" to "LSPlant Hook 引擎（LSPosed）",
        "lspd" to "LSPosed 守护模块",
        "edxposed" to "EdXposed 框架",
        "riru" to "Riru 注入框架",
        "zygisk" to "Zygisk 注入框架",
        "rezygisk" to "ReZygisk 注入框架",
        "magisk" to "Magisk 模块",
        "shamiko" to "Shamiko 隐藏模块",
        "kernelsu" to "KernelSU",
        "apatch" to "APatch",
        "substrate" to "Cydia Substrate",
        "sandhook" to "SandHook Hook 框架",
        "yahfa" to "YAHFA Hook 框架",
        "libwhale" to "Whale Hook 框架",
        "dobby" to "Dobby Inline Hook",
        "libepic" to "Epic ART Hook",
        "libpine" to "Pine ART Hook",
        "/data/adb/" to "/data/adb 特权目录映射"
    )

    private val BENIGN_MEMFD_OR_DELETED = listOf(
        "jit-cache", "jit-zygote-cache", "dalvik-jit", "ashmem", "/dev/ashmem"
    )

    fun assessProcMaps(mapsText: String?): RootCheckResult {
        val title = "进程内存映射（/proc/self/maps）注入与 Hook 痕迹"
        val impl = "读取当前进程 /proc/self/maps（扫描库名、memfd 可执行段、已删除 .so 映射）"
        if (mapsText.isNullOrBlank()) {
            return RootCheckResult(
                id = RootCheckIds.PROC_MAPS_HOOKS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "无法读取 /proc/self/maps，本项未执行。",
                implementation = impl
            )
        }

        val strongHits = LinkedHashSet<String>()
        val mediumHits = LinkedHashSet<String>()
        var lineCount = 0

        mapsText.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty()) return@forEach
            lineCount++
            val parts = line.split(Regex("\\s+"), limit = 6)
            val perms = parts.getOrNull(1).orEmpty()
            val pathPart = parts.getOrNull(5).orEmpty()
            val lowerPath = pathPart.lowercase()
            if (lowerPath.contains("secmonitor")) return@forEach

            // 1) 显式 Hook / Root / 注入库名
            for ((token, label) in MAPS_SUSPICIOUS_TOKENS) {
                if (lowerPath.contains(token)) {
                    strongHits += "$label（${pathPart.take(80)}）"
                }
            }

            // 2) 可执行（x）的 memfd 或 (deleted) 动态库（LSPosed / Zygisk / Frida 常用无文件加载方式）
            if (perms.contains('x') && pathPart.isNotEmpty()) {
                val isBenignJit = BENIGN_MEMFD_OR_DELETED.any { lowerPath.contains(it) }
                if (!isBenignJit) {
                    if (lowerPath.startsWith("/memfd:") || lowerPath.startsWith("memfd:")) {
                        strongHits += "非 JIT 的匿名内存可执行映射（$perms ${pathPart.take(70)}，常见于 Zygisk/LSPosed/无文件注入）"
                    } else if (lowerPath.endsWith("(deleted)") && (lowerPath.contains(".so") || lowerPath.contains("/data/local/tmp") || lowerPath.contains("/data/adb"))) {
                        strongHits += "已删除动态库的可执行映射（$perms ${pathPart.take(70)}）"
                    }
                }
            }

            // 3) 可读写且可执行（rwxp）的匿名/可疑代码页（Inline Hook 跳板常见）
            if (perms.startsWith("rwx") && pathPart.isEmpty()) {
                mediumHits += "存在匿名 rwxp 可读可写可执行内存段（${parts.firstOrNull().orEmpty()}，可能为 Inline Hook 跳板或 JIT 页）"
            }
        }

        return when {
            strongHits.isNotEmpty() -> RootCheckResult(
                id = RootCheckIds.PROC_MAPS_HOOKS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "在进程内存映射（共 $lineCount 行）中发现注入/Hook 特征：" +
                    (strongHits + mediumHits).take(8).joinToString("；"),
                implementation = impl
            )
            mediumHits.isNotEmpty() -> RootCheckResult(
                id = RootCheckIds.PROC_MAPS_HOOKS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.MEDIUM,
                evidence = "在 /proc/self/maps（共 $lineCount 行）中发现可疑可执行内存页：" +
                    mediumHits.take(4).joinToString("；"),
                implementation = impl
            )
            else -> RootCheckResult(
                id = RootCheckIds.PROC_MAPS_HOOKS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "已扫描 /proc/self/maps（共 $lineCount 条映射），未发现已知注入库或异常 memfd/(deleted) 可执行段（注意：若 LSPosed 未勾选本应用作用域，本进程 maps 可能不含模块）。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 4. /proc/self/smaps 代码段脏页检测（Zygisk / LSPosed LSPlant / Inline Hook 杀手锏）
    // ---------------------------------------------------------------------

    private val MONITORED_CORE_LIBS = listOf(
        "libart.so",
        "libc.so",
        "libandroid_runtime.so",
        "libbinder.so"
    )

    /**
     * 解析 `/proc/self/smaps`，检查核心系统库只读可执行代码段（`r-xp`）的 `Private_Dirty` 与 `Shared_Dirty`。
     *
     * 原理：Android 6+ 禁止 `.so` 文本重定位，正常系统库的 `r-xp` 代码段在内存中是只读共享的干净页（Dirty = 0 kB）。
     * - 当 Zygisk / ReZygisk / Riru / LSPosed 在 `zygote` 阶段 inline-hook `libart.so` / `libc.so` / `libandroid_runtime.so` 时，
     *   写时复制（CoW）会在 fork 后的子进程 `smaps` 中留下 **`Shared_Dirty > 0 kB`**；
     * - 当 LSPosed (LSPlant) / Frida / Dobby 在本进程内直接 inline-hook 代码段时，会留下 **`Private_Dirty > 0 kB`**。
     */
    fun assessSmapsInlineHooks(smapsText: String?): RootCheckResult {
        val title = "系统库代码段内存篡改检测（/proc/self/smaps 脏页）"
        val impl = "解析 /proc/self/smaps 中 libart / libc / libandroid_runtime 的 r-xp 段 Private_Dirty / Shared_Dirty（无需权限）"
        if (smapsText.isNullOrBlank()) {
            return RootCheckResult(
                id = RootCheckIds.SMAPS_INLINE_HOOK,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "无法读取 /proc/self/smaps，本项未执行。",
                implementation = impl
            )
        }

        val privateDirtyHits = LinkedHashSet<String>()
        val sharedDirtyHits = LinkedHashSet<String>()
        var inspectedSegments = 0

        var currentLib: String? = null
        var currentPrivateDirty = 0
        var currentSharedDirty = 0

        fun flushCurrent() {
            val lib = currentLib ?: return
            if (currentPrivateDirty > 0) {
                privateDirtyHits += "$lib（r-xp Private_Dirty=${currentPrivateDirty} kB，本进程代码段被改写/Inline Hook）"
            }
            if (currentSharedDirty > 0) {
                sharedDirtyHits += "$lib（r-xp Shared_Dirty=${currentSharedDirty} kB，Zygote 父进程代码段被改写，常见于 Zygisk / LSPosed / Riru）"
            }
            currentLib = null
            currentPrivateDirty = 0
            currentSharedDirty = 0
        }

        smapsText.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty()) return@forEach
            // 映射段头行特征：首段为十六进制地址范围（例如 7a100000-7a200000），不含冒号；
            // 注意整行里 dev 字段（如 fd:00）含有冒号，因此只判断首段！
            val firstToken = line.substringBefore(' ')
            if (firstToken.contains('-') && !firstToken.contains(':')) {
                flushCurrent()
                val parts = line.split(Regex("\\s+"), limit = 6)
                val perms = parts.getOrNull(1).orEmpty()
                val path = parts.getOrNull(5).orEmpty()
                if (perms == "r-xp" && path.isNotEmpty()) {
                    val matchedLib = MONITORED_CORE_LIBS.firstOrNull { lib ->
                        path.endsWith("/$lib") || path == lib
                    }
                    if (matchedLib != null) {
                        currentLib = "$matchedLib（${path.take(64)}）"
                        inspectedSegments++
                    }
                }
            } else if (currentLib != null) {
                if (line.startsWith("Private_Dirty:")) {
                    val kb = line.substringAfter(':').trim().substringBefore(' ').toIntOrNull() ?: 0
                    currentPrivateDirty += kb
                } else if (line.startsWith("Shared_Dirty:")) {
                    val kb = line.substringAfter(':').trim().substringBefore(' ').toIntOrNull() ?: 0
                    currentSharedDirty += kb
                }
            }
        }
        flushCurrent()

        if (inspectedSegments == 0) {
            return RootCheckResult(
                id = RootCheckIds.SMAPS_INLINE_HOOK,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "在 /proc/self/smaps 中未定位到目标系统库 r-xp 代码段，按「无法检查」记录。",
                implementation = impl
            )
        }

        return when {
            privateDirtyHits.isNotEmpty() || sharedDirtyHits.isNotEmpty() -> RootCheckResult(
                id = RootCheckIds.SMAPS_INLINE_HOOK,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "检测到系统库只读代码段存在脏页（Inline Hook / 内存注入强特征）：" +
                    (privateDirtyHits + sharedDirtyHits).take(6).joinToString("；"),
                implementation = impl
            )
            else -> RootCheckResult(
                id = RootCheckIds.SMAPS_INLINE_HOOK,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "已核查 $inspectedSegments 个核心系统库 r-xp 代码段（libart / libc / libandroid_runtime / libbinder），Private_Dirty 与 Shared_Dirty 均为 0 kB。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 5. /proc/self/mountinfo & /proc/self/mounts 深度扫描（含 KernelSU KSU 源与子路径 OverlayFS）
    // ---------------------------------------------------------------------

    private val MOUNT_STRONG_KEYWORDS = listOf(
        "magisk", "kernelsu", "apatch", "debug_ramdisk", "sbin/.magisk", "worker/block", "/data/adb"
    )

    private val PROTECTED_PREFIXES = listOf(
        "/system", "/vendor", "/product", "/system_ext", "/odm", "/apex"
    )

    private fun isProtectedSystemPath(path: String): Boolean =
        PROTECTED_PREFIXES.any { prefix -> path == prefix || path.startsWith("$prefix/") }

    fun assessMountTable(mountInfoText: String?, mountsText: String? = null): RootCheckResult {
        val title = "挂载表深度分析（KernelSU / Magisk / OverlayFS / 子路径覆盖）"
        val impl = "解析 /proc/self/mountinfo 与 /proc/self/mounts（无需权限）"
        if (mountInfoText.isNullOrBlank() && mountsText.isNullOrBlank()) {
            return RootCheckResult(
                id = RootCheckIds.MOUNT_ANOMALIES,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "无法读取 /proc/self/mountinfo 与 /proc/self/mounts，本项未执行。",
                implementation = impl
            )
        }

        val strongHits = LinkedHashSet<String>()
        val mediumHits = LinkedHashSet<String>()
        var lineCount = 0

        // 1) 解析 mountinfo：id parent maj:min root mountPoint mountOpts [opt...] - fsType mountSource superOpts
        if (!mountInfoText.isNullOrBlank()) {
            mountInfoText.lineSequence().forEach { raw ->
                val line = raw.trim()
                if (line.isEmpty()) return@forEach
                lineCount++
                val sepIdx = line.indexOf(" - ")
                if (sepIdx < 0) return@forEach
                val left = line.substring(0, sepIdx).split(' ')
                val right = line.substring(sepIdx + 3).split(' ')
                if (left.size < 6 || right.size < 2) return@forEach

                val rootPath = left[3]
                val mountPoint = left[4]
                val mountOpts = left[5].split(',')
                val fsType = right[0]
                val mountSource = right[1]
                val superOpts = right.getOrNull(2).orEmpty()
                val lowerAll = line.lowercase()

                // KernelSU 的 overlayfs 源名称直接为 "KSU"
                if (mountSource.equals("KSU", ignoreCase = true) ||
                    mountSource.equals("APatch", ignoreCase = true) ||
                    mountSource.equals("magisk", ignoreCase = true)
                ) {
                    strongHits += "挂载源=$mountSource → $mountPoint（$fsType，KernelSU/Root 模块挂载）"
                }

                for (kw in MOUNT_STRONG_KEYWORDS) {
                    if (lowerAll.contains(kw)) {
                        strongHits += "$mountPoint 命中 $kw（fs=$fsType source=$mountSource root=$rootPath）"
                    }
                }

                if (isProtectedSystemPath(mountPoint)) {
                    if (fsType.equals("overlay", ignoreCase = true) || fsType.equals("overlayfs", ignoreCase = true)) {
                        strongHits += "$mountPoint 存在 overlay 覆盖挂载（source=$mountSource，常见于 KernelSU / Magisk 模块）"
                    }
                    if (fsType.equals("tmpfs", ignoreCase = true) &&
                        (mountPoint.startsWith("/system/bin") || mountPoint.startsWith("/system/xbin") || mountPoint.startsWith("/vendor/bin"))
                    ) {
                        strongHits += "$mountPoint 被 tmpfs 覆盖挂载（Magic Mount 特征）"
                    }
                    if (mountSource.startsWith("/dev/block/loop") && !mountPoint.startsWith("/apex")) {
                        mediumHits += "$mountPoint 由回环镜像挂载（$mountSource，常见于 KernelSU modules.img）"
                    }
                    if (mountPoint == "/system/etc/hosts" || mountPoint == "/etc/hosts") {
                        mediumHits += "$mountPoint 存在独立绑定挂载（Systemless Hosts 特征）"
                    }
                    if (mountOpts.contains("rw") && !mountPoint.startsWith("/apex")) {
                        mediumHits += "$mountPoint 以 rw（可写）方式挂载（$fsType）"
                    }
                }
                if (superOpts.contains("upperdir=/data/adb", ignoreCase = true) ||
                    superOpts.contains("lowerdir=/data/adb", ignoreCase = true)
                ) {
                    strongHits += "OverlayFS 选项引用 /data/adb（$mountPoint）"
                }
            }
        }

        // 2) 兜底解析 /proc/self/mounts
        if (!mountsText.isNullOrBlank()) {
            mountsText.lineSequence().forEach { raw ->
                val line = raw.trim()
                if (line.isEmpty()) return@forEach
                if (mountInfoText.isNullOrBlank()) lineCount++
                val parts = line.split(' ')
                if (parts.size < 4) return@forEach
                val device = parts[0]
                val mountPoint = parts[1]
                val fsType = parts[2]
                val options = parts[3].split(',')
                val lowerLine = line.lowercase()

                if (device.equals("KSU", ignoreCase = true) || device.equals("APatch", ignoreCase = true)) {
                    strongHits += "挂载设备=$device → $mountPoint（$fsType）"
                }
                for (kw in MOUNT_STRONG_KEYWORDS) {
                    if (lowerLine.contains(kw)) {
                        strongHits += "$mountPoint（$fsType，命中 $kw：$device）"
                    }
                }
                if (isProtectedSystemPath(mountPoint)) {
                    if (fsType.equals("overlay", ignoreCase = true) || fsType.equals("overlayfs", ignoreCase = true)) {
                        strongHits += "$mountPoint 使用 overlay 覆盖挂载（device=$device）"
                    }
                    if (fsType.equals("tmpfs", ignoreCase = true) &&
                        (mountPoint.startsWith("/system/bin") || mountPoint.startsWith("/system/xbin") || mountPoint.startsWith("/vendor/bin"))
                    ) {
                        strongHits += "$mountPoint 被 tmpfs 覆盖挂载（Magic Mount）"
                    }
                    if (options.contains("rw") && !mountPoint.startsWith("/apex")) {
                        mediumHits += "$mountPoint 以 rw（可写）方式挂载（$fsType）"
                    }
                }
            }
        }

        return when {
            strongHits.isNotEmpty() -> RootCheckResult(
                id = RootCheckIds.MOUNT_ANOMALIES,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "挂载表（共 $lineCount 项）命中强特征：" +
                    (strongHits + mediumHits).take(6).joinToString("；"),
                implementation = impl
            )
            mediumHits.isNotEmpty() -> RootCheckResult(
                id = RootCheckIds.MOUNT_ANOMALIES,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.MEDIUM,
                evidence = "挂载表（共 $lineCount 项）发现异常挂载：" +
                    mediumHits.take(6).joinToString("；"),
                implementation = impl
            )
            else -> RootCheckResult(
                id = RootCheckIds.MOUNT_ANOMALIES,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "已解析挂载表（共 $lineCount 项），未发现 KSU/Magisk/APatch 挂载源、系统子路径 overlay/tmpfs 覆盖或可写系统分区（注意：KernelSU 默认对未授权应用执行 umount 卸载模块，因此仍可能被隐藏）。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 6. 系统安全属性细粒度核查
    // ---------------------------------------------------------------------

    fun assessSystemProperties(props: Map<String, String>): RootCheckResult {
        val title = "系统安全属性深度核查（getprop 明细）"
        val impl = "批量解析 getprop 安全属性（公开属性，无需权限）"
        if (props.isEmpty()) {
            return RootCheckResult(
                id = RootCheckIds.SYSTEM_PROPS_DETAIL,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "无法通过 getprop 读取系统属性，本项未执行。",
                implementation = impl
            )
        }

        val strongHits = ArrayList<String>()
        val mediumHits = ArrayList<String>()
        val observed = ArrayList<String>()

        fun observe(key: String): String? {
            val v = props[key]?.trim()
            if (!v.isNullOrEmpty()) observed += "$key=$v"
            return v
        }

        if (observe("ro.debuggable") == "1") strongHits += "ro.debuggable=1（系统允许全局调试）"
        if (observe("ro.secure") == "0") strongHits += "ro.secure=0（adb/系统非安全模式）"
        if (observe("service.adb.root") == "1") strongHits += "service.adb.root=1（adbd 以 root 身份运行）"

        val buildType = observe("ro.build.type")
        if (buildType == "eng" || buildType == "userdebug") {
            mediumHits += "ro.build.type=$buildType（非正式 user 构建）"
        }
        val buildTags = observe("ro.build.tags")
        if (buildTags != null && (buildTags.contains("test-keys", true) || buildTags.contains("dev-keys", true))) {
            strongHits += "ro.build.tags=$buildTags（非正式发布签名）"
        }
        val vbmetaState = observe("ro.boot.vbmeta.device_state")
        if (vbmetaState.equals("unlocked", ignoreCase = true)) {
            strongHits += "ro.boot.vbmeta.device_state=unlocked（VBMeta 已解锁）"
        }
        val verityMode = observe("ro.boot.veritymode")
        if (verityMode.equals("disabled", ignoreCase = true) || verityMode.equals("logging", ignoreCase = true)) {
            mediumHits += "ro.boot.veritymode=$verityMode（dm-verity 未强制）"
        }
        val warranty = observe("ro.boot.warranty_bit") ?: observe("ro.warranty_bit")
        if (warranty == "1") {
            mediumHits += "warranty_bit=1（保修/熔断位已触发）"
        }

        props.entries.forEach { (k, v) ->
            val kl = k.lowercase()
            if (kl.contains("magisk") || kl.contains("kernelsu") || kl.contains("su_daemon") ||
                kl.contains("lsposed") || kl.contains("zygisk") || kl.contains("susfs") || kl.contains("apatch")
            ) {
                strongHits += "$k=$v（检测到 root/hook 相关属性）"
            }
        }

        val observedText = if (observed.isEmpty()) "无关键键输出" else observed.joinToString(" · ")
        return when {
            strongHits.isNotEmpty() -> RootCheckResult(
                id = RootCheckIds.SYSTEM_PROPS_DETAIL,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "命中高风险属性：" + (strongHits + mediumHits).joinToString("；") +
                    "。原始读数：$observedText",
                implementation = impl
            )
            mediumHits.isNotEmpty() -> RootCheckResult(
                id = RootCheckIds.SYSTEM_PROPS_DETAIL,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.MEDIUM,
                evidence = "命中异常属性：" + mediumHits.joinToString("；") +
                    "。原始读数：$observedText",
                implementation = impl
            )
            else -> RootCheckResult(
                id = RootCheckIds.SYSTEM_PROPS_DETAIL,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "核心安全属性正常。原始读数：$observedText",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 7. TracerPid (/proc/self/status)
    // ---------------------------------------------------------------------

    fun parseTracerPid(statusText: String?): Int? {
        if (statusText.isNullOrBlank()) return null
        val line = statusText.lineSequence()
            .firstOrNull { it.trim().startsWith("TracerPid:", ignoreCase = true) }
            ?: return null
        return line.substringAfter(':').trim().toIntOrNull()
    }

    fun assessTracerPid(statusText: String?): RootCheckResult {
        val title = "进程被跟踪检测（TracerPid）"
        val impl = "读取 /proc/self/status 中的 TracerPid（无需权限）"
        val pid = parseTracerPid(statusText)
        return when {
            pid == null -> RootCheckResult(
                id = RootCheckIds.TRACER_PID,
                title = title,
                group = RootCheckGroup.RUNTIME,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "无法读取或解析 /proc/self/status 中的 TracerPid。",
                implementation = impl
            )
            pid > 0 -> RootCheckResult(
                id = RootCheckIds.TRACER_PID,
                title = title,
                group = RootCheckGroup.RUNTIME,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "检测到 TracerPid=$pid（非 0），说明有外部进程正在通过 ptrace 跟踪本应用（如 gdb / lldb / Frida / 调试器）。",
                implementation = impl
            )
            else -> RootCheckResult(
                id = RootCheckIds.TRACER_PID,
                title = title,
                group = RootCheckGroup.RUNTIME,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "TracerPid=0，当前未发现外部 ptrace 进程跟踪本应用。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 8. Frida / Hook 线程与本地默认端口扫描
    // ---------------------------------------------------------------------

    private val FRIDA_OR_HOOK_THREAD_NAMES = setOf(
        "gmain", "gdbus", "gum-js-loop", "pool-frida", "frida-helper", "linjector",
        "lspd", "lsposed", "zygisk"
    )

    private val FRIDA_PORT_HEX = listOf(":69A2", ":69A3")

    fun assessFridaRuntime(threadNames: List<String>?, tcpTableLines: List<String>?): RootCheckResult {
        val title = "Frida / Hook 线程与默认端口特征"
        val impl = "读取 /proc/self/task/*/comm 与 /proc/net/tcp（无需网络权限）"
        if (threadNames == null && tcpTableLines == null) {
            return RootCheckResult(
                id = RootCheckIds.FRIDA_RUNTIME,
                title = title,
                group = RootCheckGroup.RUNTIME,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "无法读取进程线程名与本地连接表，本项未执行。",
                implementation = impl
            )
        }

        val hits = ArrayList<String>()
        threadNames?.forEach { name ->
            val trimmed = name.trim().lowercase()
            if (trimmed in FRIDA_OR_HOOK_THREAD_NAMES ||
                trimmed.contains("frida") || trimmed.contains("lsposed") || trimmed.contains("xposed")
            ) {
                hits += "线程名命中：$trimmed"
            }
        }
        tcpTableLines?.forEach { line ->
            val upper = line.uppercase()
            val parts = upper.trim().split(Regex("\\s+"))
            if (parts.size >= 4 && parts[3] == "0A") {
                val localAddr = parts[1]
                for (portHex in FRIDA_PORT_HEX) {
                    if (localAddr.endsWith(portHex)) {
                        val portDec = portHex.removePrefix(":").toInt(16)
                        hits += "本地端口 $portDec（$portHex）处于 LISTEN 状态"
                    }
                }
            }
        }

        val scopeNote = buildString {
            append("已检查线程 ").append(threadNames?.size ?: 0).append(" 个")
            if (tcpTableLines != null) {
                append(" · /proc/net/tcp 可读")
            } else {
                append(" · /proc/net/tcp 在 Android 10+ 默认不可读")
            }
        }

        return if (hits.isNotEmpty()) {
            RootCheckResult(
                id = RootCheckIds.FRIDA_RUNTIME,
                title = title,
                group = RootCheckGroup.RUNTIME,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "发现 Frida / Hook 运行时特征：" + hits.distinct().joinToString("；") + "（$scopeNote）。",
                implementation = impl
            )
        } else {
            RootCheckResult(
                id = RootCheckIds.FRIDA_RUNTIME,
                title = title,
                group = RootCheckGroup.RUNTIME,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "未发现已知 Frida / Hook 线程名或默认监听端口（$scopeNote）。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 9. /proc/self/fd 打开文件描述符扫描
    // ---------------------------------------------------------------------

    private val FD_SUSPICIOUS_TOKENS = listOf(
        "magisk", "kernelsu", "apatch", "lspd", "lsposed", "xposed", "zygisk", "frida", "/data/adb/"
    )

    fun assessOpenFds(fdTargets: List<String>?): RootCheckResult {
        val title = "进程文件描述符（/proc/self/fd）异常句柄"
        val impl = "Os.readlink 遍历 /proc/self/fd/*（无需权限）"
        if (fdTargets == null) {
            return RootCheckResult(
                id = RootCheckIds.OPEN_FD_HOOKS,
                title = title,
                group = RootCheckGroup.RUNTIME,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.MEDIUM,
                evidence = "无法枚举 /proc/self/fd，本项未执行。",
                implementation = impl
            )
        }
        val hits = LinkedHashSet<String>()
        fdTargets.forEach { target ->
            val lower = target.lowercase()
            if (lower.contains("secmonitor")) return@forEach
            FD_SUSPICIOUS_TOKENS.forEach { tok ->
                if (lower.contains(tok)) {
                    hits += target.take(80)
                }
            }
        }
        return if (hits.isNotEmpty()) {
            RootCheckResult(
                id = RootCheckIds.OPEN_FD_HOOKS,
                title = title,
                group = RootCheckGroup.RUNTIME,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "本进程持有指向 Root/Hook/注入框架的文件描述符：${hits.take(6).joinToString("；")}（共检查 ${fdTargets.size} 个句柄）。",
                implementation = impl
            )
        } else {
            RootCheckResult(
                id = RootCheckIds.OPEN_FD_HOOKS,
                title = title,
                group = RootCheckGroup.RUNTIME,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.MEDIUM,
                evidence = "已检查本进程 ${fdTargets.size} 个打开句柄，未发现指向 Magisk/KernelSU/LSPosed/Frida 的文件描述符。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 10. 增强模式：主动 su 探测结果判定
    // ---------------------------------------------------------------------

    fun assessActiveSuProbe(
        probeAllowed: Boolean,
        suVersionOutput: String?,
        suIdOutput: String?,
        suDeniedByManager: Boolean,
        errorNote: String?
    ): RootCheckResult {
        val title = "【增强】主动 su 版本与提权验证"
        val impl = "增强模式：主动执行 su -v / su -c id（仅用户勾选允许后执行）"
        if (!probeAllowed) {
            return RootCheckResult(
                id = RootCheckIds.ENHANCED_SU_PROBE,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "增强模式已开启，但尚未勾选「允许主动 su 提权探测」。为避免意外弹出 Root 管理器授权对话框，默认不执行主动 su 调用。",
                implementation = impl,
                enhancedOnly = true
            )
        }

        val hasUidZero = suIdOutput?.contains("uid=0", ignoreCase = true) == true
        val versionClean = suVersionOutput?.trim()?.take(80).orEmpty()

        return when {
            hasUidZero -> RootCheckResult(
                id = RootCheckIds.ENHANCED_SU_PROBE,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "su 提权成功并确认获得 root 身份！id 输出：${suIdOutput?.trim()?.take(80)}" +
                    (if (versionClean.isNotEmpty()) " · su 版本：$versionClean" else ""),
                implementation = impl,
                enhancedOnly = true
            )
            versionClean.isNotEmpty() -> RootCheckResult(
                id = RootCheckIds.ENHANCED_SU_PROBE,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "su 二进制存在并响应了版本查询（su -v 输出：$versionClean），" +
                    (if (suDeniedByManager) "但提权请求被 Root 管理器拒绝或超时。" else "未完成 uid=0 提权。"),
                implementation = impl,
                enhancedOnly = true
            )
            suDeniedByManager -> RootCheckResult(
                id = RootCheckIds.ENHANCED_SU_PROBE,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "执行 su 时收到权限拒绝/管理器拦截响应（而非「文件不存在」），表明系统中存在 su 入口。",
                implementation = impl,
                enhancedOnly = true
            )
            else -> RootCheckResult(
                id = RootCheckIds.ENHANCED_SU_PROBE,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "主动执行 su -v / su -c id 均未找到可执行入口" +
                    (if (!errorNote.isNullOrBlank()) "（$errorNote）" else "") +
                    "。注意：KernelSU 默认仅对管理器内显式授权的 UID 暴露 su，未授权普通应用调用 su 会返回不存在。",
                implementation = impl,
                enhancedOnly = true
            )
        }
    }
}
