package com.dsh.secmonitor.monitor

import android.util.Log
import com.dsh.secmonitor.core.RootParsers
import java.util.concurrent.TimeUnit

/**
 * 轻量系统属性与命令输出读取工具（仅在后台线程调用）。
 *
 * 一次 `getprop` 批量读取全部公开属性，避免为几十个属性反复 fork 子进程；
 * 所有子进程均带超时保护，避免挂起检测线程。
 */
object SystemPropReader {

    private const val TAG = "SystemPropReader"

    data class CommandResult(
        val stdout: String,
        val stderr: String,
        val exitCode: Int?,
        val timedOut: Boolean,
        val error: String?
    )

    /** 一次性读取全部公开系统属性。 */
    fun readAllProps(): Map<String, String> {
        val result = exec(listOf("getprop"), timeoutMs = 2000L)
        if (result.stdout.isBlank()) return emptyMap()
        return RootParsers.parseGetpropOutput(result.stdout)
    }

    /** 执行单条只读命令并附带超时保护。 */
    fun exec(command: List<String>, timeoutMs: Long = 2000L): CommandResult {
        var process: Process? = null
        return try {
            process = ProcessBuilder(command).start()
            val stdoutBuf = StringBuilder()
            val stderrBuf = StringBuilder()
            val outThread = Thread {
                try {
                    process.inputStream.bufferedReader().use { reader ->
                        val text = reader.readText()
                        stdoutBuf.append(text.take(MAX_CAPTURE_CHARS))
                    }
                } catch (_: Throwable) {
                }
            }
            val errThread = Thread {
                try {
                    process.errorStream.bufferedReader().use { reader ->
                        val text = reader.readText()
                        stderrBuf.append(text.take(MAX_CAPTURE_CHARS))
                    }
                } catch (_: Throwable) {
                }
            }
            outThread.start()
            errThread.start()

            // waitFor(timeout) 与 destroyForcibly() 都是 API 26+；minSdk 24 需按版本分支
            val finished = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            } else {
                val deadline = System.currentTimeMillis() + timeoutMs
                var done = false
                while (System.currentTimeMillis() < deadline) {
                    done = try {
                        process.exitValue()
                        true
                    } catch (e: IllegalThreadStateException) {
                        Thread.sleep(50L)
                        false
                    }
                }
                done
            }
            if (!finished) {
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                    process.destroyForcibly()
                } else {
                    process.destroy()
                }
                outThread.join(200L)
                errThread.join(200L)
                CommandResult(
                    stdout = stdoutBuf.toString(),
                    stderr = stderrBuf.toString(),
                    exitCode = null,
                    timedOut = true,
                    error = "命令执行超时（>${timeoutMs}ms）"
                )
            } else {
                outThread.join(300L)
                errThread.join(300L)
                CommandResult(
                    stdout = stdoutBuf.toString(),
                    stderr = stderrBuf.toString(),
                    exitCode = process.exitValue(),
                    timedOut = false,
                    error = null
                )
            }
        } catch (t: Throwable) {
            Log.d(TAG, "命令执行失败 ${command.firstOrNull()}：${t.message}")
            CommandResult(
                stdout = "",
                stderr = "",
                exitCode = null,
                timedOut = false,
                error = t.javaClass.simpleName + ": " + (t.message ?: "")
            )
        } finally {
            try {
                process?.destroy()
            } catch (_: Throwable) {
            }
        }
    }

    private const val MAX_CAPTURE_CHARS = 128 * 1024
}
