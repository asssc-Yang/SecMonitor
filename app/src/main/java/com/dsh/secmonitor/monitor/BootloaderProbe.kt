package com.dsh.secmonitor.monitor

import android.util.Log
import com.dsh.secmonitor.core.BootloaderInfo
import com.dsh.secmonitor.core.BootloaderStateParser
import java.io.File

/**
 * 读取 bootloader 锁状态。
 *
 * 读取顺序（优先不执行任何命令）：
 * 1. /proc/cmdline（公开可读文本）
 * 2. /proc/bootconfig（Android 11+ 起取代 cmdline）
 * 3. getprop androidboot.flash.locked / androidboot.verifiedbootstate（仅在两个文件都读不到时使用）
 *
 * 必须在后台线程调用（第 3 步会执行 shell）。
 */
object BootloaderProbe {

    private const val TAG = "BootloaderProbe"

    fun read(): BootloaderInfo {
        readFile(CMDLINE_PATH)?.let { text ->
            val info = BootloaderStateParser.from(text, CMDLINE_PATH)
            if (info.source.isNotEmpty() && hasUsefulValue(info)) return info
        }
        readFile(BOOTCONFIG_PATH)?.let { text ->
            val info = BootloaderStateParser.from(text, BOOTCONFIG_PATH)
            if (info.source.isNotEmpty() && hasUsefulValue(info)) return info
        }
        readViaGetprop()?.let { return it }
        return BootloaderInfo(
            verifiedBootState = null,
            flashLocked = null,
            verityMode = null,
            source = "",
            raw = emptyMap()
        )
    }

    private fun hasUsefulValue(info: BootloaderInfo): Boolean =
        info.verifiedBootState != null || info.flashLocked != null

    private fun readFile(path: String): String? = try {
        val file = File(path)
        if (file.exists() && file.canRead()) file.readText() else null
    } catch (t: Throwable) {
        Log.d(TAG, "读取 " + path + " 失败：" + t.javaClass.simpleName)
        null
    }

    private fun readViaGetprop(): BootloaderInfo? {
        return try {
            val builder = StringBuilder()
            listOf("androidboot.verifiedbootstate", "androidboot.flash.locked", "androidboot.veritymode").forEach { key ->
                val value = execGetprop(key)
                if (!value.isNullOrEmpty()) {
                    builder.append(key.removePrefix("androidboot.")).append('=').append(value).append('\n')
                }
            }
            if (builder.isEmpty()) {
                null
            } else {
                BootloaderStateParser.from(builder.toString(), "getprop")
            }
        } catch (t: Throwable) {
            Log.d(TAG, "getprop 读取失败：" + t.javaClass.simpleName)
            null
        }
    }

    private fun execGetprop(key: String): String? = try {
        val process = ProcessBuilder("getprop", key).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().use { it.readText() }.trim()
        process.waitFor()
        output.ifEmpty { null }
    } catch (t: Throwable) {
        null
    }

    private const val CMDLINE_PATH = "/proc/cmdline"
    private const val BOOTCONFIG_PATH = "/proc/bootconfig"
}
