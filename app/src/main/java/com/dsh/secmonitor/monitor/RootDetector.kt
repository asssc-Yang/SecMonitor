package com.dsh.secmonitor.monitor

import android.app.Activity
import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Debug
import android.provider.Settings
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.telephony.TelephonyManager
import android.util.Log
import com.dsh.secmonitor.core.BootloaderClassifier
import com.dsh.secmonitor.core.EnhancedDetectionConfig
import com.dsh.secmonitor.core.RootCheckGroup
import com.dsh.secmonitor.core.RootCheckIds
import com.dsh.secmonitor.core.RootCheckResult
import com.dsh.secmonitor.core.RootCheckStatus
import com.dsh.secmonitor.core.RootCheckStrength
import com.dsh.secmonitor.core.RootParsers
import com.scottyab.rootbeer.RootBeer
import java.io.File
import java.lang.reflect.Modifier
import java.security.KeyStore

/**
 * Root / KernelSU / Xposed / LSPosed / Zygisk / 系统完整性深度检测。
 *
 * 标准模式（默认，不申请任何运行时权限、不触发 Root 管理器弹窗）：
 * - Bootloader 锁 / Verified Boot 状态（/proc/cmdline、/proc/bootconfig、getprop）；
 * - 硬件 Keystore 密钥证明（Key Attestation / RootOfTrust，TEE/StrongBox 级验证）；
 * - 内核版本与构建来源（/proc/version + Os.uname，识别 KernelSU / SukiSU / APatch / 第三方 CI 编译内核）；
 * - SELinux 强制访问控制状态（/sys/fs/selinux/enforce 与 getenforce）；
 * - 系统安全属性细粒度核查（显式列出原始键值）；
 * - 系统库代码段内存篡改检测（/proc/self/smaps r-xp 段 Private_Dirty / Shared_Dirty，捕捉 Zygisk / LSPosed LSPlant / Inline Hook）；
 * - 进程内存映射 `/proc/self/maps`（库名、非 JIT memfd 可执行段、已删除 .so、匿名 rwxp 跳板页）；
 * - 挂载表 `/proc/self/mountinfo` 与 `/proc/self/mounts`（KernelSU `KSU` 源、子路径 OverlayFS、loop 镜像、/data/adb 绑定挂载）；
 * - Hook 框架运行时深度检测（全线程堆栈、Java 方法 ACC_NATIVE 篡改检测、多 ClassLoader 类检测与环境变量）；
 * - Xposed / LSPosed 模块元数据与 Root 管理器识别（通过 `<queries><intent>` 扫描 `xposedmodule` 元数据、MODULE_SETTINGS 入口及桌面管理器特征，不使用 QUERY_ALL_PACKAGES）；
 * - `Os.lstat` 路径差异探测（在可遍历父目录区分 ENOENT 与 EACCES/存在）；
 * - 动态 `$PATH` 敏感二进制扫描 + 扩展 su / Magisk / KernelSU / APatch / LSPosed 痕迹路径 + 系统目录写权限；
 * - RootBeer 0.1.2 全量逐项检查；
 * - 运行时完整性：调试器、TracerPid、Frida/Hook 线程与默认端口、/proc/self/fd 异常句柄、用户 CA 证书、ADB、开发者选项。
 *
 * 增强模式（用户手动开启，默认关闭）：
 * - 可选主动 `su -v` / `su -c id` 提权验证（需用户额外勾选允许，防止意外弹出授权窗）；
 * - 提权成功时进一步深度核查 `/data/adb/modules` 与后台运行守护进程（`ksud`、`lspd`、`zygiskd`、`magiskd`、`frida-server`）。
 *
 * 必须在后台线程调用。
 */
class RootDetector(private val context: Context) {

    fun run(
        enhancedConfig: EnhancedDetectionConfig = EnhancedDetectionConfig(),
        cachedProps: Map<String, String>? = null
    ): List<RootCheckResult> {
        val props = cachedProps ?: SystemPropReader.readAllProps()
        val rootBeer = try {
            RootBeer(context.applicationContext)
        } catch (t: Throwable) {
            Log.w(TAG, "RootBeer 初始化失败", t)
            null
        }

        val results = ArrayList<RootCheckResult>(36)

        // ==== 一、核心底层、内核与内存注入检测（强证据）====

        // 1. Bootloader 锁状态
        results += try {
            BootloaderClassifier.assess(BootloaderProbe.read())
        } catch (t: Throwable) {
            RootCheckResult(
                id = RootCheckIds.BOOTLOADER_LOCK,
                title = "Bootloader 锁 / 验证启动状态",
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "读取 bootloader 状态时抛出异常（${t.javaClass.simpleName}），本项未执行，不能当作「未发现」。",
                implementation = "读取 /proc/cmdline 与 /proc/bootconfig"
            )
        }

        // 2. 硬件 Keystore 密钥证明（Key Attestation / RootOfTrust）
        results += KeyAttestationProbe.check()

        // 3. 内核版本与构建来源（识别 KernelSU / SukiSU / APatch / 第三方 CI 编译 GKI 内核）
        val procVersion = readTextFile("/proc/version")
        val unameRelease = runCatching { Os.uname().release }.getOrNull()
        results += RootParsers.assessKernelVersion(procVersion, unameRelease)

        // 4. SELinux 状态
        results += checkSelinux()

        // 5. 系统安全属性深度核查
        results += RootParsers.assessSystemProperties(props)

        // 6. /proc/self/smaps 系统库 r-xp 代码段脏页检测（Zygisk / LSPosed LSPlant / Inline Hook）
        results += RootParsers.assessSmapsInlineHooks(readTextFile("/proc/self/smaps"))

        // 7. 进程内存映射（/proc/self/maps）注入、memfd 与 Hook 模块扫描
        val mapsText = readTextFile("/proc/self/maps")
        results += RootParsers.assessProcMaps(mapsText)

        // 8. 挂载表深度分析（优先 mountinfo + 兜底 mounts，识别 KernelSU KSU 源与子路径 OverlayFS）
        val mountInfoText = readTextFile("/proc/self/mountinfo")
        val mountsText = readTextFile("/proc/self/mounts") ?: readTextFile("/proc/mounts")
        results += RootParsers.assessMountTable(mountInfoText, mountsText)

        // 9. Hook 框架运行时深度检测（全线程栈 + 方法 native 标志篡改 + 多 ClassLoader + 环境变量）
        results += checkHookRuntime()

        // 10. Os.lstat 可遍历目录路径探测（区分 ENOENT 与 EACCES/存在）
        results += checkSyscallStatProbe()

        // 11. su 二进制文件（RootBeer + 扩展路径扫描）
        val suPathsFound = scanPaths(SU_PATHS)
        if (rootBeer != null) {
            results += booleanCheck(
                id = RootCheckIds.SU_BINARY,
                title = "su 二进制文件（常见系统路径）",
                strength = RootCheckStrength.STRONG,
                implementation = "RootBeer.checkForSuBinary() + 本项目 ${SU_PATHS.size} 条路径扫描",
                hitEvidence = if (suPathsFound.isNotEmpty()) {
                    "命中路径：" + suPathsFound.joinToString("、")
                } else {
                    "RootBeer 报告存在 su 二进制文件（本项目路径列表未命中，可能位于其它位置）"
                },
                clearEvidence = "在 RootBeer 与本项目扫描的 ${SU_PATHS.size} 条路径中均未发现 su 二进制文件。",
                block = { suPathsFound.isNotEmpty() || rootBeer.checkForSuBinary() }
            )

            results += booleanCheck(
                id = RootCheckIds.SU_EXISTS,
                title = "su 命令可执行（which su）",
                strength = RootCheckStrength.STRONG,
                implementation = "RootBeer.checkSuExists()",
                hitEvidence = "RootBeer 通过 which su 在 PATH 中找到了 su 命令。",
                clearEvidence = "在 PATH 中未找到 su 命令。",
                block = { rootBeer.checkSuExists() }
            )

            results += booleanCheck(
                id = RootCheckIds.MAGISK_BINARY,
                title = "Magisk 二进制文件",
                strength = RootCheckStrength.STRONG,
                implementation = "RootBeer.checkForMagiskBinary()",
                hitEvidence = "RootBeer 在常见路径中发现了 Magisk 相关二进制文件。",
                clearEvidence = "未发现 Magisk 相关二进制文件。",
                block = { rootBeer.checkForMagiskBinary() }
            )

            results += booleanCheck(
                id = RootCheckIds.DANGEROUS_PROPS,
                title = "危险的系统属性（RootBeer 核查）",
                strength = RootCheckStrength.STRONG,
                implementation = "RootBeer.checkForDangerousProps()",
                hitEvidence = "RootBeer 检测到系统属性处于可调试 / 非安全构建状态（ro.debuggable=1 或 ro.secure=0）。",
                clearEvidence = "RootBeer 系统属性核查未发现异常。",
                block = { rootBeer.checkForDangerousProps() }
            )

            results += booleanCheck(
                id = RootCheckIds.TEST_KEYS,
                title = "测试签名构建（test-keys）",
                strength = RootCheckStrength.STRONG,
                implementation = "RootBeer.detectTestKeys()",
                hitEvidence = "系统 Build.TAGS 包含 test-keys，说明系统镜像使用测试签名构建。",
                clearEvidence = "系统 Build.TAGS 不包含 test-keys。",
                block = { rootBeer.detectTestKeys() }
            )

            val nativeLoadable = try {
                rootBeer.canLoadNativeLibrary()
            } catch (_: Throwable) {
                false
            }
            results += if (nativeLoadable) {
                booleanCheck(
                    id = RootCheckIds.NATIVE,
                    title = "原生层 root 检测（JNI）",
                    strength = RootCheckStrength.STRONG,
                    implementation = "RootBeer.checkForRootNative()",
                    hitEvidence = "原生层检测在进程环境或 PATH 中发现了 su。",
                    clearEvidence = "原生层检测未发现 su。",
                    block = { rootBeer.checkForRootNative() }
                )
            } else {
                RootCheckResult(
                    id = RootCheckIds.NATIVE,
                    title = "原生层 root 检测（JNI）",
                    group = RootCheckGroup.ROOT,
                    status = RootCheckStatus.UNAVAILABLE,
                    strength = RootCheckStrength.STRONG,
                    evidence = "RootBeer 的原生库无法加载（当前设备 / ABI 不支持）。该项未执行，不能当作「未发现」，因此计为无法检查。",
                    implementation = "RootBeer.canLoadNativeLibrary()"
                )
            }
        } else {
            results += RootCheckResult(
                id = "engine",
                title = "RootBeer 引擎初始化失败",
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "无法创建 RootBeer 实例，相关检查项跳过（本项目自研检查仍正常执行）。",
                implementation = "RootBeer(context)"
            )
        }

        // 12. 动态 $PATH 敏感二进制扫描
        results += checkPathBinaries()

        // ==== 二、中等证据（应用包名、Xposed 模块元数据、目录痕迹）====

        // 13. 已安装 Xposed / LSPosed 模块及重打包 Root 管理器元数据扫描
        results += checkInstalledXposedModulesAndManagers()

        // 14. 现代 Root / Hook 工具包名检查
        results += packageCheck(
            id = RootCheckIds.MODERN_ROOT_APPS,
            title = "现代 Root / Hook 工具应用（KernelSU / SukiSU / APatch / LSPosed 等）",
            strength = RootCheckStrength.MEDIUM,
            packages = MODERN_ROOT_PACKAGES
        )

        if (rootBeer != null) {
            results += booleanCheck(
                id = RootCheckIds.ROOT_APPS,
                title = "Root 管理应用（RootBeer 清单）",
                strength = RootCheckStrength.MEDIUM,
                implementation = "RootBeer.detectRootManagementApps()",
                hitEvidence = "设备上安装了 RootBeer 已知的 root 管理应用（如 Magisk / SuperSU / KingRoot 等）。",
                clearEvidence = "未发现 RootBeer 已知的 root 管理应用（重打包或 HMA 隐藏后无法按包名发现）。",
                block = { rootBeer.detectRootManagementApps() }
            )

            results += booleanCheck(
                id = RootCheckIds.CLOAKING_APPS,
                title = "Root 隐藏 / 伪装应用",
                strength = RootCheckStrength.MEDIUM,
                implementation = "RootBeer.detectRootCloakingApps()",
                hitEvidence = "设备上安装了已知的 root 隐藏类应用（用于向其它应用隐瞒 root 状态）。",
                clearEvidence = "未发现已知的 root 隐藏类应用。",
                block = { rootBeer.detectRootCloakingApps() }
            )

            results += booleanCheck(
                id = RootCheckIds.RW_PATHS,
                title = "系统分区可写（RootBeer /proc/mounts）",
                strength = RootCheckStrength.MEDIUM,
                implementation = "RootBeer.checkForRWPaths()",
                hitEvidence = "检测到本应只读的系统分区被以可写方式挂载（常见于 root 或自定义系统）。",
                clearEvidence = "未检测到系统分区被以可写方式挂载。",
                block = { rootBeer.checkForRWPaths() }
            )
        }

        results += checkWritableSystemDirs()

        val magiskPathsFound = scanPaths(MAGISK_AND_HOOK_PATHS)
        results += if (magiskPathsFound.isNotEmpty()) {
            RootCheckResult(
                id = RootCheckIds.MAGISK_PATHS,
                title = "Magisk / KernelSU / APatch / Xposed 痕迹路径",
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.MEDIUM,
                evidence = "命中路径：" + magiskPathsFound.joinToString("、"),
                implementation = "本项目 ${MAGISK_AND_HOOK_PATHS.size} 条路径扫描"
            )
        } else {
            RootCheckResult(
                id = RootCheckIds.MAGISK_PATHS,
                title = "Magisk / KernelSU / APatch / Xposed 痕迹路径",
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.MEDIUM,
                evidence = "未命中任何普通应用可读的痕迹路径（已查 ${MAGISK_AND_HOOK_PATHS.size} 条）。但 /data/adb 等目录对普通应用不可见（SELinux 限制），" +
                    "因此本项对现代 Magisk / KernelSU / APatch 无法得出「未发现」结论，按「无法检查」记录。",
                implementation = "本项目 ${MAGISK_AND_HOOK_PATHS.size} 条路径扫描"
            )
        }

        // ==== 三、弱证据 ====

        if (rootBeer != null) {
            results += booleanCheck(
                id = RootCheckIds.BUSYBOX,
                title = "BusyBox 二进制文件",
                strength = RootCheckStrength.WEAK,
                implementation = "RootBeer.checkForBusyBoxBinary()",
                hitEvidence = "发现 BusyBox 二进制文件（很多正常应用也会自带，因此只算弱证据）。",
                clearEvidence = "未发现 BusyBox 二进制文件。",
                block = { rootBeer.checkForBusyBoxBinary() }
            )

            results += booleanCheck(
                id = RootCheckIds.DANGEROUS_APPS,
                title = "已知风险应用（破解 / 注入 / 修改类）",
                strength = RootCheckStrength.WEAK,
                implementation = "RootBeer.detectPotentiallyDangerousApps()",
                hitEvidence = "设备上安装了 RootBeer 已知的风险应用（破解、注入、修改类）。它们本身不等同于 root，只作为弱证据参考。",
                clearEvidence = "未发现 RootBeer 已知的风险应用。",
                block = { rootBeer.detectPotentiallyDangerousApps() }
            )
        }

        // ==== 四、增强模式专属 Root 检查 ====
        if (enhancedConfig.enabled) {
            val (suProbeResult, rootShellGranted) = runEnhancedSuProbe(enhancedConfig.allowActiveSuProbe)
            results += suProbeResult
            results += runEnhancedPrivilegedFsCheck(enhancedConfig.allowActiveSuProbe, rootShellGranted)
        }

        // ==== 五、运行时完整性（不参与 root 判定）====

        val debuggerConnected = try {
            Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        } catch (_: Throwable) {
            false
        }
        results += RootCheckResult(
            id = RootCheckIds.DEBUGGER,
            title = "调试器是否连接到本应用进程",
            group = RootCheckGroup.RUNTIME,
            status = if (debuggerConnected) RootCheckStatus.HIT else RootCheckStatus.CLEAR,
            strength = RootCheckStrength.STRONG,
            evidence = if (debuggerConnected) {
                "检测到调试器已连接本应用进程（Debug.isDebuggerConnected）。调试器可以读写本进程内存、绕过本应用的检测与防护。"
            } else {
                "当前没有调试器连接到本应用进程。"
            },
            implementation = "android.os.Debug.isDebuggerConnected()"
        )

        results += RootParsers.assessTracerPid(readTextFile("/proc/self/status"))
        results += checkFridaRuntime()
        results += checkOpenFds()
        results += checkUserCaCerts()

        results += globalSettingCheck(
            id = RootCheckIds.ADB,
            title = "USB 调试（ADB）是否开启",
            key = Settings.Global.ADB_ENABLED,
            hitEvidence = "系统设置显示 USB 调试（ADB）处于开启状态。这是开发相关状态，不是 root 证据，但意味着设备可通过数据线执行高权限命令。",
            clearEvidence = "USB 调试（ADB）处于关闭状态。"
        )

        results += globalSettingCheck(
            id = RootCheckIds.DEVELOPER_OPTIONS,
            title = "开发者选项是否开启",
            key = Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
            hitEvidence = "系统设置显示开发者选项处于开启状态（信息性提示，不是 root 证据）。",
            clearEvidence = "开发者选项处于关闭状态。"
        )

        return results
    }

    // ---------------------------------------------------------------------
    // 深度检测项实现
    // ---------------------------------------------------------------------

    private fun checkSelinux(): RootCheckResult {
        val enforceContent = readTextFile("/sys/fs/selinux/enforce")
        val cmdOut = if (enforceContent == null) {
            SystemPropReader.exec(listOf("getenforce"), timeoutMs = 1500L).stdout
        } else {
            null
        }
        return RootParsers.assessSelinux(enforceContent, cmdOut)
    }

    /**
     * Hook 框架运行时深度检测：
     * 1) 多 ClassLoader 检测 Xposed/LSPosed/Substrate/Epic/Pine 核心类与类加载器链；
     * 2) 扫描进程内**全部活跃线程**（Thread.getAllStackTraces）的线程名与调用栈；
     * 3) 反射检查多个纯 Java Android API 是否被篡改为 ACC_NATIVE（Xposed/EdXposed/YAHFA 经典特征）；
     * 4) 检查 LD_PRELOAD / java.class.path / vxp 环境变量。
     */
    private fun checkHookRuntime(): RootCheckResult {
        val title = "Hook 框架运行时深度检测（全线程栈 / 方法篡改 / 类加载器）"
        val impl = "多 ClassLoader + Thread.getAllStackTraces() + Java 方法 ACC_NATIVE 校验 + 环境变量（无需权限）"
        val hits = LinkedHashSet<String>()

        // 1) 多 ClassLoader 探测
        val hookClasses = listOf(
            "de.robv.android.xposed.XposedBridge",
            "de.robv.android.xposed.XposedHelpers",
            "org.lsposed.lspd.core.Main",
            "com.saurik.substrate.MS",
            "me.weishu.epic.art.EpicNative",
            "top.canyie.pine.Pine"
        )
        val loaders = listOfNotNull(
            context.classLoader,
            runCatching { ClassLoader.getSystemClassLoader() }.getOrNull(),
            runCatching { Thread.currentThread().contextClassLoader }.getOrNull()
        ).distinct()

        loaders.forEach { cl ->
            var cur: ClassLoader? = cl
            var depth = 0
            while (cur != null && depth < 8) {
                val loader = cur
                val clName = loader.javaClass.name
                val lower = clName.lowercase()
                if (lower.contains("xposed") || lower.contains("lsposed") || lower.contains("lspd") ||
                    lower.contains("inmemorydex") || lower.contains("sandhook") || lower.contains("pine")
                ) {
                    hits += "异常 ClassLoader 链节点：$clName"
                }
                cur = runCatching { loader.parent }.getOrNull()
                depth++
            }
            hookClasses.forEach { className ->
                try {
                    Class.forName(className, false, cl)
                    hits += "类已加载：$className"
                } catch (_: ClassNotFoundException) {
                } catch (_: Throwable) {
                }
            }
        }

        // 2) 扫描进程内全部线程堆栈（不限于当前后台检测线程）
        val stackTokens = listOf(
            "xposed", "lsposed", "lsphooker", "edhooker", "lspd", "edxposed",
            "substrate", "frida", "sandhook", "yahfa", "lsplant", "zygisk"
        )
        try {
            val allStacks = Thread.getAllStackTraces()
            allStacks.forEach { (thread, frames) ->
                val tName = thread.name.lowercase()
                for (t in stackTokens) {
                    if (tName.contains(t)) {
                        hits += "活跃线程名命中：${thread.name}"
                    }
                }
                for (el in frames) {
                    val cls = el.className.lowercase()
                    if (cls.startsWith("com.dsh.secmonitor")) continue
                    for (t in stackTokens) {
                        if (cls.contains(t)) {
                            hits += "线程 [${thread.name}] 调用栈命中：${el.className}.${el.methodName}"
                        }
                    }
                }
            }
        } catch (_: Throwable) {
        }

        // 3) 反射检测纯 Java 方法是否被 Hook 引擎改为 native（ACC_NATIVE）
        val pureJavaMethods = listOf(
            Triple(Activity::class.java, "onCreate", arrayOf<Class<*>>(android.os.Bundle::class.java)),
            Triple(Application::class.java, "onCreate", emptyArray()),
            Triple(File::class.java, "exists", emptyArray()),
            Triple(ProcessBuilder::class.java, "start", emptyArray()),
            Triple(TelephonyManager::class.java, "getNetworkOperatorName", emptyArray())
        )
        pureJavaMethods.forEach { (clazz, name, params) ->
            try {
                val method = clazz.getDeclaredMethod(name, *params)
                if (Modifier.isNative(method.modifiers)) {
                    hits += "方法 ${clazz.simpleName}.$name 被篡改为 native（典型 Xposed/ART Hook 特征）"
                }
            } catch (_: Throwable) {
            }
        }

        // 4) 环境变量
        val ldPreload = runCatching { System.getenv("LD_PRELOAD") }.getOrNull().orEmpty()
        if (ldPreload.isNotBlank()) {
            hits += "LD_PRELOAD 非空：$ldPreload"
        }
        val classPath = runCatching { System.getProperty("java.class.path") }.getOrNull().orEmpty()
        if (classPath.contains("XposedBridge", ignoreCase = true) || classPath.contains("lspd", ignoreCase = true)) {
            hits += "java.class.path 含 Hook 框架：$classPath"
        }
        val vxpProp = runCatching { System.getProperty("vxp") }.getOrNull()
        if (!vxpProp.isNullOrBlank()) {
            hits += "系统属性 vxp=$vxpProp（VirtualXposed 特征）"
        }

        return if (hits.isNotEmpty()) {
            RootCheckResult(
                id = RootCheckIds.HOOK_RUNTIME,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "发现 Hook 运行时特征：" + hits.take(8).joinToString("；"),
                implementation = impl
            )
        } else {
            RootCheckResult(
                id = RootCheckIds.HOOK_RUNTIME,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "全线程调用栈、纯 Java 方法标志、类加载器链与环境变量均未发现 Hook 迹象（注意：现代 LSPosed 仅对勾选了作用域的进程加载模块，若未勾选本应用，建议对照「smaps 代码段脏页」与「Xposed 模块扫描」结果）。",
                implementation = impl
            )
        }
    }

    /**
     * 扫描已安装的 Xposed / LSPosed 模块（通过 Manifest `<meta-data android:name="xposedmodule" />` 与
     * `de.robv.android.xposed.category.MODULE_SETTINGS`）以及可能重打包/分支版的 KernelSU / Magisk / LSPosed 管理器。
     * 依赖 `<queries><intent>`，无需 `QUERY_ALL_PACKAGES` 权限。
     */
    private fun checkInstalledXposedModulesAndManagers(): RootCheckResult {
        val title = "Xposed / LSPosed 模块与 Root 管理器元数据扫描"
        val impl = "PackageManager.queryIntentActivities（MODULE_SETTINGS + LAUNCHER 元数据，无需 QUERY_ALL_PACKAGES）"
        val pm = context.packageManager
        val xposedModules = LinkedHashSet<String>()
        val rootManagers = LinkedHashSet<String>()
        var scannedCount = 0

        try {
            // 1) 专门查声明了 Xposed MODULE_SETTINGS 的模块
            val modIntent = Intent(Intent.ACTION_MAIN).addCategory("de.robv.android.xposed.category.MODULE_SETTINGS")
            @Suppress("DEPRECATION")
            val modList = pm.queryIntentActivities(modIntent, PackageManager.GET_META_DATA)
            modList.forEach { ri ->
                val pkg = ri.activityInfo?.packageName ?: return@forEach
                val label = runCatching { ri.loadLabel(pm).toString() }.getOrDefault(pkg)
                xposedModules += "$label（$pkg）"
            }

            // 2) 扫描可见桌面启动应用的 meta-data（xposedmodule / xposedminversion）与管理器名称特征
            val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            @Suppress("DEPRECATION")
            val launchers = pm.queryIntentActivities(launcherIntent, PackageManager.GET_META_DATA)
            val seenPkgs = HashSet<String>()
            launchers.forEach { ri ->
                val pkg = ri.activityInfo?.packageName ?: return@forEach
                if (!seenPkgs.add(pkg) || pkg == context.packageName) return@forEach
                scannedCount++
                val appInfo = runCatching {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(pkg, PackageManager.GET_META_DATA)
                }.getOrNull()
                val label = runCatching { ri.loadLabel(pm).toString().trim() }.getOrDefault(pkg)
                val meta = appInfo?.metaData
                val isXposedMod = meta != null && (
                    meta.getBoolean("xposedmodule", false) ||
                        meta.containsKey("xposedminversion") ||
                        meta.containsKey("xposeddescription")
                    )
                if (isXposedMod) {
                    xposedModules += "$label（$pkg）"
                }

                val pkgLower = pkg.lowercase()
                val labelLower = label.lowercase()
                val managerKeyword = MANAGER_NAME_KEYWORDS.firstOrNull { kw ->
                    pkgLower.contains(kw) || labelLower == kw || labelLower.startsWith("$kw ") || labelLower.startsWith("$kw-")
                }
                if (managerKeyword != null) {
                    rootManagers += "$label（$pkg，命中 $managerKeyword）"
                }
            }
        } catch (t: Throwable) {
            return RootCheckResult(
                id = RootCheckIds.XPOSED_MODULES,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.MEDIUM,
                evidence = "扫描应用元数据失败（${t.javaClass.simpleName}），本项未完成。",
                implementation = impl
            )
        }

        val allHits = ArrayList<String>()
        if (xposedModules.isNotEmpty()) {
            allHits += "发现 ${xposedModules.size} 个 Xposed/LSPosed 模块：${xposedModules.take(6).joinToString("、")}"
        }
        if (rootManagers.isNotEmpty()) {
            allHits += "发现疑似 Root/Hook 管理器：${rootManagers.take(6).joinToString("、")}"
        }

        return if (allHits.isNotEmpty()) {
            RootCheckResult(
                id = RootCheckIds.XPOSED_MODULES,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.MEDIUM,
                evidence = allHits.joinToString("；") + "（共核查 $scannedCount 个可见应用）。",
                implementation = impl
            )
        } else {
            RootCheckResult(
                id = RootCheckIds.XPOSED_MODULES,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.MEDIUM,
                evidence = "已核查 $scannedCount 个可见应用元数据与启动项，未发现 Xposed 模块或已知 Root 管理器（注意：若启用了 HideMyApplist 隐藏应用列表，对应应用会对普通查询完全不可见）。",
                implementation = impl
            )
        }
    }

    /**
     * 使用 `Os.lstat` 探测可遍历父目录下的 Root/Magisk/KSU/Frida 路径，
     * 区分 `ENOENT`（确实不存在）与 `EXISTS` / `EACCES`（存在但被权限拦截）。
     */
    private fun checkSyscallStatProbe(): RootCheckResult {
        val title = "底层 stat 路径差异探测（EXISTS / EACCES）"
        val impl = "android.system.Os.lstat()（仅探测父目录可遍历路径，避免误伤 /data/adb）"
        val targets = listOf(
            "/debug_ramdisk/su",
            "/debug_ramdisk/.magisk",
            "/sbin/.magisk",
            "/sbin/magisk",
            "/sbin/su",
            "/dev/.magisk",
            "/dev/magisk",
            "/dev/ksu",
            "/data/local/tmp/frida-server",
            "/data/local/tmp/ksud",
            "/data/local/tmp/magisk"
        )
        val hits = ArrayList<String>()
        targets.forEach { path ->
            try {
                Os.lstat(path)
                hits += "$path（存在）"
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EACCES || e.errno == OsConstants.EPERM) {
                    // 验证父目录本身不是 EACCES，避免父目录不可遍历导致误判
                    val parent = File(path).parent
                    val parentTraversable = parent != null && try {
                        Os.stat(parent)
                        true
                    } catch (_: Throwable) {
                        false
                    }
                    if (parentTraversable) {
                        hits += "$path（返回 EACCES/EPERM=${e.errno}，疑似存在但被隐藏/限制访问）"
                    }
                }
            } catch (_: Throwable) {
            }
        }
        return if (hits.isNotEmpty()) {
            RootCheckResult(
                id = RootCheckIds.SYSCALL_STAT_PROBE,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "底层 lstat 探测命中：${hits.joinToString("；")}",
                implementation = impl
            )
        } else {
            RootCheckResult(
                id = RootCheckIds.SYSCALL_STAT_PROBE,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "已用 Os.lstat 探测 ${targets.size} 个目标路径，均返回 ENOENT 或父目录不可遍历。",
                implementation = impl
            )
        }
    }

    private fun checkPathBinaries(): RootCheckResult {
        val title = "环境变量 PATH 中的敏感二进制扫描"
        val impl = "遍历 System.getenv(\"PATH\") 扫描 su / magisk / ksud / apd / daemonsu"
        val pathEnv = runCatching { System.getenv("PATH") }.getOrNull()
        if (pathEnv.isNullOrBlank()) {
            return RootCheckResult(
                id = RootCheckIds.PATH_BINARIES,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "无法读取 PATH 环境变量。",
                implementation = impl
            )
        }
        val dirs = pathEnv.split(":").filter { it.isNotBlank() }.distinct()
        val targets = listOf("su", "magisk", "magiskpolicy", "ksud", "apd", "daemonsu", "supolicy")
        val found = ArrayList<String>()
        dirs.forEach { dir ->
            targets.forEach { bin ->
                try {
                    val f = File(dir, bin)
                    if (f.exists()) found += f.absolutePath
                } catch (_: Throwable) {
                }
            }
        }
        return if (found.isNotEmpty()) {
            RootCheckResult(
                id = RootCheckIds.PATH_BINARIES,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "在 PATH 目录中发现敏感可执行文件：${found.distinct().joinToString("、")}（已扫 ${dirs.size} 个目录）。",
                implementation = impl
            )
        } else {
            RootCheckResult(
                id = RootCheckIds.PATH_BINARIES,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "已遍历 PATH 中 ${dirs.size} 个目录（${dirs.take(5).joinToString(":")}），未发现 su / magisk / ksud / apd 等二进制。",
                implementation = impl
            )
        }
    }

    private fun checkWritableSystemDirs(): RootCheckResult {
        val title = "关键系统目录写权限检查"
        val impl = "File.canWrite() 检查 /system、/vendor、/sbin、/etc、/data（无需权限）"
        val dirs = listOf("/system", "/system/bin", "/system/xbin", "/vendor/bin", "/sbin", "/etc", "/data")
        val writable = dirs.filter { path ->
            try {
                val f = File(path)
                f.exists() && f.canWrite()
            } catch (_: Throwable) {
                false
            }
        }
        return if (writable.isNotEmpty()) {
            RootCheckResult(
                id = RootCheckIds.WRITABLE_SYSTEM_DIRS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.MEDIUM,
                evidence = "普通应用对以下系统目录具有写权限：${writable.joinToString("、")}（正常系统应全部只读或拒绝访问）。",
                implementation = impl
            )
        } else {
            RootCheckResult(
                id = RootCheckIds.WRITABLE_SYSTEM_DIRS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.MEDIUM,
                evidence = "已核查 ${dirs.size} 个关键系统目录，普通应用均无写权限。",
                implementation = impl
            )
        }
    }

    private fun checkFridaRuntime(): RootCheckResult {
        val threadNames = try {
            val taskDir = File("/proc/self/task")
            if (taskDir.exists() && taskDir.isDirectory) {
                taskDir.listFiles()?.mapNotNull { tidDir ->
                    readTextFile(File(tidDir, "comm").absolutePath)?.trim()
                }
            } else {
                null
            }
        } catch (_: Throwable) {
            null
        }
        val tcpLines = buildList {
            readTextFile("/proc/net/tcp")?.lineSequence()?.forEach { add(it) }
            readTextFile("/proc/net/tcp6")?.lineSequence()?.forEach { add(it) }
        }.ifEmpty { null }
        return RootParsers.assessFridaRuntime(threadNames, tcpLines)
    }

    private fun checkOpenFds(): RootCheckResult {
        val targets = try {
            val fdDir = File("/proc/self/fd")
            if (fdDir.exists() && fdDir.isDirectory) {
                fdDir.listFiles()?.mapNotNull { fd ->
                    runCatching { Os.readlink(fd.absolutePath) }.getOrNull()
                }
            } else {
                null
            }
        } catch (_: Throwable) {
            null
        }
        return RootParsers.assessOpenFds(targets)
    }

    private fun checkUserCaCerts(): RootCheckResult {
        val title = "用户安装的 CA 根证书（抓包 / 中间人参考）"
        val impl = "KeyStore(\"AndroidCAStore\") 枚举 user:* 别名（无需权限）"
        return try {
            val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
            val userAliases = ArrayList<String>()
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                if (alias.startsWith("user:")) {
                    userAliases += alias
                }
            }
            if (userAliases.isNotEmpty()) {
                RootCheckResult(
                    id = RootCheckIds.USER_CA_CERTS,
                    title = title,
                    group = RootCheckGroup.RUNTIME,
                    status = RootCheckStatus.HIT,
                    strength = RootCheckStrength.INFO,
                    evidence = "检测到 ${userAliases.size} 个用户级 CA 根证书（如 ${userAliases.take(3).joinToString("、")}）。" +
                        "这不是 root 证据，但常用于 HTTPS 抓包代理（如 Charles / mitmproxy / 企业 VPN）。",
                    implementation = impl
                )
            } else {
                RootCheckResult(
                    id = RootCheckIds.USER_CA_CERTS,
                    title = title,
                    group = RootCheckGroup.RUNTIME,
                    status = RootCheckStatus.CLEAR,
                    strength = RootCheckStrength.INFO,
                    evidence = "系统凭据库中未发现用户自行安装的 CA 根证书。",
                    implementation = impl
                )
            }
        } catch (t: Throwable) {
            RootCheckResult(
                id = RootCheckIds.USER_CA_CERTS,
                title = title,
                group = RootCheckGroup.RUNTIME,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.INFO,
                evidence = "无法读取 AndroidCAStore（${t.javaClass.simpleName}）。",
                implementation = impl
            )
        }
    }

    // ---------------------------------------------------------------------
    // 增强模式专属检测
    // ---------------------------------------------------------------------

    private fun runEnhancedSuProbe(allowActiveSuProbe: Boolean): Pair<RootCheckResult, Boolean> {
        if (!allowActiveSuProbe) {
            return RootParsers.assessActiveSuProbe(
                probeAllowed = false,
                suVersionOutput = null,
                suIdOutput = null,
                suDeniedByManager = false,
                errorNote = null
            ) to false
        }
        val verRes = SystemPropReader.exec(listOf("su", "-v"), timeoutMs = 2000L)
        val idRes = SystemPropReader.exec(listOf("su", "-c", "id"), timeoutMs = 2500L)

        val combinedErr = (verRes.stderr + " " + idRes.stderr + " " + (verRes.error ?: "") + " " + (idRes.error ?: "")).lowercase()
        val notFound = combinedErr.contains("no such file") || combinedErr.contains("error=2")
        val denied = !notFound && (
            combinedErr.contains("permission denied") ||
                combinedErr.contains("denied") ||
                combinedErr.contains("not allowed") ||
                verRes.exitCode == 13 ||
                idRes.exitCode == 13 ||
                idRes.timedOut
            )
        val granted = idRes.stdout.contains("uid=0", ignoreCase = true)

        val result = RootParsers.assessActiveSuProbe(
            probeAllowed = true,
            suVersionOutput = verRes.stdout.ifBlank { null },
            suIdOutput = idRes.stdout.ifBlank { null },
            suDeniedByManager = denied,
            errorNote = listOfNotNull(verRes.error, idRes.error).firstOrNull()
        )
        return result to granted
    }

    private fun runEnhancedPrivilegedFsCheck(
        allowActiveSuProbe: Boolean,
        rootShellGranted: Boolean
    ): RootCheckResult {
        val title = "【增强】受限目录与后台守护进程深度核查（/data/adb & ps）"
        val impl = "增强模式：仅在主动 su 提权获批后读取 /data/adb/modules 与后台 Root/Hook 进程"
        if (!allowActiveSuProbe || !rootShellGranted) {
            return RootCheckResult(
                id = RootCheckIds.ENHANCED_ROOT_PRIV_FS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = if (!allowActiveSuProbe) {
                    "未开启「允许主动 su 提权探测」，普通应用无权限访问 /data/adb 或其他进程列表，本项未执行。"
                } else {
                    "未获得 root shell 授权（KernelSU 需在管理器内为本应用授权），无法访问 /data/adb 与后台守护进程，按「无法检查」记录。"
                },
                implementation = impl,
                enhancedOnly = true
            )
        }

        val lsAdb = SystemPropReader.exec(listOf("su", "-c", "ls /data/adb"), timeoutMs = 2000L)
        val lsModules = SystemPropReader.exec(listOf("su", "-c", "ls /data/adb/modules"), timeoutMs = 2000L)
        val psOut = SystemPropReader.exec(listOf("su", "-c", "ps -A"), timeoutMs = 2500L)

        val adbEntries = lsAdb.stdout.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val moduleEntries = lsModules.stdout.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val daemonKeywords = listOf("ksud", "lspd", "magiskd", "zygiskd", "rezygisk", "frida-server", "apd", "daemonsu")
        val runningDaemons = LinkedHashSet<String>()
        psOut.stdout.lineSequence().forEach { line ->
            val lower = line.lowercase()
            daemonKeywords.forEach { kw ->
                if (lower.contains(kw)) runningDaemons += kw
            }
        }

        return if (adbEntries.isNotEmpty() || moduleEntries.isNotEmpty() || runningDaemons.isNotEmpty()) {
            RootCheckResult(
                id = RootCheckIds.ENHANCED_ROOT_PRIV_FS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = buildString {
                    if (runningDaemons.isNotEmpty()) {
                        append("后台活跃守护进程：").append(runningDaemons.joinToString("、"))
                    }
                    if (adbEntries.isNotEmpty()) {
                        if (isNotEmpty()) append(" · ")
                        append("/data/adb 内容：").append(adbEntries.take(10).joinToString("、"))
                    }
                    if (moduleEntries.isNotEmpty()) {
                        if (isNotEmpty()) append(" · ")
                        append("已安装模块（").append(moduleEntries.size).append(" 个）：")
                            .append(moduleEntries.take(10).joinToString("、"))
                    }
                },
                implementation = impl,
                enhancedOnly = true
            )
        } else {
            RootCheckResult(
                id = RootCheckIds.ENHANCED_ROOT_PRIV_FS,
                title = title,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "已通过 root shell 核查 /data/adb 与进程列表，未发现模块目录或已知守护进程。",
                implementation = impl,
                enhancedOnly = true
            )
        }
    }

    // ---------------------------------------------------------------------

    private fun booleanCheck(
        id: String,
        title: String,
        strength: RootCheckStrength,
        implementation: String,
        hitEvidence: String,
        clearEvidence: String,
        block: () -> Boolean
    ): RootCheckResult = try {
        val hit = block()
        RootCheckResult(
            id = id,
            title = title,
            group = RootCheckGroup.ROOT,
            status = if (hit) RootCheckStatus.HIT else RootCheckStatus.CLEAR,
            strength = strength,
            evidence = if (hit) hitEvidence else clearEvidence,
            implementation = implementation
        )
    } catch (t: Throwable) {
        RootCheckResult(
            id = id,
            title = title,
            group = RootCheckGroup.ROOT,
            status = RootCheckStatus.UNAVAILABLE,
            strength = strength,
            evidence = "检查过程抛出异常（${t.javaClass.simpleName}），本项未完成，不能当作「未发现」。",
            implementation = implementation
        )
    }

    private fun packageCheck(
        id: String,
        title: String,
        strength: RootCheckStrength,
        packages: List<String>
    ): RootCheckResult {
        val pm = context.packageManager
        val found = ArrayList<String>()
        var visibilityLimited = false
        packages.forEach { pkg ->
            try {
                pm.getPackageInfo(pkg, 0)
                found += pkg
            } catch (_: PackageManager.NameNotFoundException) {
            } catch (_: Throwable) {
                visibilityLimited = true
            }
        }
        return RootCheckResult(
            id = id,
            title = title,
            group = RootCheckGroup.ROOT,
            status = if (found.isNotEmpty()) RootCheckStatus.HIT else RootCheckStatus.CLEAR,
            strength = strength,
            evidence = if (found.isNotEmpty()) {
                "发现已安装：" + found.joinToString("、")
            } else {
                "未发现列表中的 ${packages.size} 个现代 Root / Hook 包名。" +
                    "注意：KernelSU / APatch 改包名或 HideMyApplist 隐藏后无法按固定包名检出。" +
                    if (visibilityLimited) "（本次查询中有异常，结果可能不完整）" else ""
            },
            implementation = "PackageManager + <queries> 声明（无需 QUERY_ALL_PACKAGES）"
        )
    }

    private fun globalSettingCheck(
        id: String,
        title: String,
        key: String,
        hitEvidence: String,
        clearEvidence: String
    ): RootCheckResult {
        val value = try {
            Settings.Global.getInt(context.contentResolver, key, 0)
        } catch (_: Throwable) {
            -1
        }
        val status = when {
            value < 0 -> RootCheckStatus.UNAVAILABLE
            value == 1 -> RootCheckStatus.HIT
            else -> RootCheckStatus.CLEAR
        }
        return RootCheckResult(
            id = id,
            title = title,
            group = RootCheckGroup.RUNTIME,
            status = status,
            strength = RootCheckStrength.INFO,
            evidence = when (status) {
                RootCheckStatus.HIT -> hitEvidence
                RootCheckStatus.CLEAR -> clearEvidence
                else -> "无法读取该系统设置项（可能被系统策略限制）。"
            },
            implementation = "Settings.Global.getInt($key)"
        )
    }

    private fun scanPaths(paths: List<String>): List<String> {
        val found = ArrayList<String>()
        paths.forEach { path ->
            try {
                if (File(path).exists()) found += path
            } catch (_: Throwable) {
            }
        }
        return found
    }

    private fun readTextFile(path: String): String? = try {
        val file = File(path)
        if (file.exists() && file.canRead()) file.readText() else null
    } catch (_: Throwable) {
        null
    }

    private companion object {
        const val TAG = "RootDetector"

        val SU_PATHS = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/su/xbin/su",
            "/system/sbin/su",
            "/vendor/bin/su",
            "/product/bin/su",
            "/odm/bin/su",
            "/system_ext/bin/su",
            "/apex/com.android.runtime/bin/su",
            "/system/bin/failsafe/su",
            "/data/local/su",
            "/data/local/bin/su",
            "/data/local/xbin/su",
            "/system/xbin/daemonsu",
            "/system/bin/.ext/.su",
            "/system/usr/we-need-root/su-backup",
            "/system/xbin/mu",
            "/debug_ramdisk/su",
            "/magisk/.core/bin/su",
            "/sbin/magisk",
            "/system/bin/magisk",
            "/vendor/bin/magisk"
        )

        val MAGISK_AND_HOOK_PATHS = listOf(
            "/sbin/.magisk",
            "/sbin/.core",
            "/dev/.magisk",
            "/dev/.magisk.unblock",
            "/dev/magisk",
            "/dev/ksu",
            "/cache/.disable_magisk",
            "/data/adb/magisk",
            "/data/adb/modules",
            "/data/adb/ksu",
            "/data/adb/ksud",
            "/data/adb/ap",
            "/data/adb/apd",
            "/data/adb/lspd",
            "/data/adb/shamiko",
            "/data/adb/tricky_store",
            "/system/framework/XposedBridge.jar",
            "/system/lib/libxposed_art.so",
            "/system/lib64/libxposed_art.so",
            "/system/xposed.prop",
            "/data/local/tmp/frida-server"
        )

        val MODERN_ROOT_PACKAGES = listOf(
            "me.weishu.kernelsu",
            "me.weishu.kernelsu.debug",
            "com.rifsxd.ksunext",
            "com.shirkneko.sukisu",
            "me.shirkneko.sukisu",
            "com.sukisu.ultra",
            "com.rsuntk.kernelsu",
            "com.kowx712.kernelsu",
            "me.bmax.apatch",
            "me.bmax.apatch.debug",
            "me.garfieldhan.apatch.next",
            "com.topjohnwu.magisk.debug",
            "io.github.huskydg.magisk",
            "io.github.vvb2060.magisk",
            "org.lsposed.manager",
            "io.github.lsposed.manager",
            "org.lsposed.lspatch",
            "com.jingmatrix.lspatch",
            "com.fox2code.mmm",
            "com.dergoogler.mmrl",
            "com.sanmer.mrepo",
            "com.tsng.hidemyapplist",
            "icu.nullptr.applistdetector",
            "moe.shizuku.privileged.api"
        )

        val MANAGER_NAME_KEYWORDS = listOf(
            "kernelsu",
            "ksunext",
            "sukisu",
            "apatch",
            "lsposed",
            "lspatch",
            "edxposed",
            "magisk",
            "hidemyapplist",
            "hide my applist",
            "shizuku",
            "mmrl"
        )
    }
}
