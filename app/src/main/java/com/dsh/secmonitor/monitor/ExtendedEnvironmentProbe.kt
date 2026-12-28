package com.dsh.secmonitor.monitor

import android.content.Context
import android.media.AudioManager
import android.os.Build
import android.util.Log
import com.dsh.secmonitor.core.HookScanResult
import com.dsh.secmonitor.core.HookScanner
import java.io.File
import java.net.NetworkInterface

/**
 * 「复刻梆梆风控检查清单」所需的采集层：全部使用公开 API 与公开文件，**不申请任何权限**。
 *
 * 采集项与对方方法的对应关系见 [com.dsh.secmonitor.core.EnvironmentSignals] 的说明。
 * 必须在后台线程调用（读 /proc、枚举网卡都有 IO 开销）。
 */
class ExtendedEnvironmentProbe(private val context: Context) {

    /** 读 /proc/self/maps 并扫描注入/Hook 痕迹（弱化版 checkInlineHook）。 */
    fun scanHookArtifacts(): HookScanResult = try {
        val file = File("/proc/self/maps")
        if (!file.exists() || !file.canRead()) {
            HookScanResult(scanned = false, matchedTokens = emptyList(), sampleLines = emptyList(), totalLines = 0)
        } else {
            HookScanner.scanMaps(file.readText())
        }
    } catch (t: Throwable) {
        Log.d(TAG, "读取 /proc/self/maps 失败：" + t.javaClass.simpleName)
        HookScanResult(scanned = false, matchedTokens = emptyList(), sampleLines = emptyList(), totalLines = 0)
    }

    /** 本应用的数据目录（容器类工具通常把数据放在自己的沙箱路径下）。 */
    fun dataDir(): String = try {
        context.applicationContext.dataDir?.absolutePath ?: ""
    } catch (t: Throwable) {
        ""
    }

    /** 系统代理属性（Java 系统属性，无需权限、不联网）。 */
    fun proxyHost(): String? = try {
        System.getProperty("http.proxyHost")
    } catch (t: Throwable) {
        null
    }

    /** VPN / 隧道类网卡（java.net，无需权限）。 */
    fun vpnInterfaces(): List<String> {
        val names = ArrayList<String>()
        try {
            val en = NetworkInterface.getNetworkInterfaces() ?: return names
            en.toList().forEach { nif ->
                val name = nif.name.orEmpty()
                if (nif.isUp && !nif.isLoopback) {
                    names += name
                }
            }
        } catch (t: Throwable) {
            Log.d(TAG, "枚举网卡失败：" + t.javaClass.simpleName)
        }
        return names
    }

    /** 是否有应用正在录音（API 24+；Android 10+ 起多数情况下只返回空列表）。 */
    fun activeRecordingCount(): Int? = try {
        val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        am?.activeRecordingConfigurations?.size
    } catch (t: Throwable) {
        null
    }

    /** 已安装的虚拟环境 / 多开类应用（依赖 Manifest 中 <queries> 的具体包名，无需权限）。 */
    fun installedPackages(packages: List<String>): List<String> {
        val pm = context.packageManager
        val found = ArrayList<String>()
        packages.forEach { pkg ->
            try {
                pm.getPackageInfo(pkg, 0)
                found += pkg
            } catch (t: Throwable) {
                // 未安装，或（Android 11+）未在 <queries> 中声明导致不可见
            }
        }
        return found
    }

    companion object {
        private const val TAG = "ExtendedEnvironmentProbe"

        /** 虚拟环境 / 沙箱 / 多开类应用包名（需要在 Manifest 的 <queries> 里声明）。 */
        val VIRTUAL_ENV_PACKAGES = listOf(
            "io.virtualapp",
            "com.vmos.pro",
            "com.vmos.lite",
            "com.lbe.parallel",
            "com.lbe.parallel.intl",
            "com.excelliance.multiaccounts",
            "com.excelliance.dualaid",
            "com.parallel.space.lite"
        )
    }
}
