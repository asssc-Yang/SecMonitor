package com.dsh.secmonitor.core

/**
 * Bootloader 锁状态与验证启动状态。
 *
 * Android 内核把这些信息以 androidboot.* 参数的形式暴露在 /proc/cmdline 或 /proc/bootconfig 中，
 * 二者都是**公开可读的文本文件**，因此本项目优先用文件读取获取（不需要权限、不需要 shell）。
 * 仅当两个文件都读不到时，才退回 getprop 读取（与 RootBeer 的做法一致）。
 *
 * 关键键：
 * - androidboot.flash.locked  = 1（已锁定） / 0（已解锁）
 * - androidboot.verifiedbootstate = green（已锁定且官方签名） / yellow（锁定了自定义密钥） / orange（已解锁） / red（验证失败）
 * - androidboot.veritymode = enforcing / disabled
 */
data class BootloaderInfo(
    val verifiedBootState: String?,
    val flashLocked: Boolean?,
    val verityMode: String?,
    /** 数据来源，例如 /proc/cmdline、/proc/bootconfig、getprop。 */
    val source: String,
    val raw: Map<String, String>
)

object BootloaderStateParser {

    /**
     * 解析 cmdline / bootconfig 文本，取出 androidboot.* 键值。
     *
     * cmdline 形如： "console=ttyMSM0 androidboot.flash.locked=1 androidboot.verifiedbootstate=green"
     * bootconfig 形如："androidboot.flash.locked = 1"（每行一个键值）。
     */
    fun parseKeyValues(text: String): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        text.split("\n").forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty()) return@forEach
            // 按空白切分后统一处理三种写法：
            //   key=value （cmdline 常见）
            //   key = value （bootconfig 常见）
            //   key= 后跟 value（空格分隔）
            val tokens = line.split(" ").flatMap { it.split("\t") }.filter { it.isNotEmpty() }
            var index = 0
            while (index < tokens.size) {
                val token = tokens[index]
                if (token.contains('=')) {
                    val split = token.indexOf('=')
                    val key = token.substring(0, split)
                    val value = token.substring(split + 1)
                    if (key.startsWith(PREFIX)) {
                        if (value.isEmpty() && index + 1 < tokens.size) {
                            result[key.removePrefix(PREFIX)] = tokens[index + 1]
                            index += 2
                            continue
                        }
                        if (value.isNotEmpty()) {
                            result[key.removePrefix(PREFIX)] = value
                        }
                    }
                } else if (index + 2 < tokens.size && tokens[index + 1] == "=" && token.startsWith(PREFIX)) {
                    result[token.removePrefix(PREFIX)] = tokens[index + 2]
                    index += 3
                    continue
                }
                index++
            }
        }
        return result
    }

    private const val PREFIX = "androidboot."

    fun from(text: String, source: String): BootloaderInfo {
        val kv = parseKeyValues(text)
        val lockedRaw = kv["flash.locked"]
        val locked = when {
            lockedRaw == null -> null
            lockedRaw == "1" || lockedRaw.equals("true", ignoreCase = true) -> true
            lockedRaw == "0" || lockedRaw.equals("false", ignoreCase = true) -> false
            else -> null
        }
        return BootloaderInfo(
            verifiedBootState = kv["verifiedbootstate"],
            flashLocked = locked,
            verityMode = kv["veritymode"],
            source = source,
            raw = kv
        )
    }

    /** 供界面显示的原始值摘要。 */
    fun describe(info: BootloaderInfo): String {
        if (info.source.isEmpty()) return "无法读取 bootloader 状态（/proc/cmdline 与 /proc/bootconfig 均不可读）"
        val parts = ArrayList<String>()
        parts.add("来源 " + info.source)
        parts.add("verifiedbootstate=" + (info.verifiedBootState ?: "未提供"))
        parts.add(
            "flash.locked=" + when (info.flashLocked) {
                true -> "1（已锁定）"
                false -> "0（已解锁）"
                null -> "未提供"
            }
        )
        parts.add("veritymode=" + (info.verityMode ?: "未提供"))
        return parts.joinToString(" · ")
    }
}

object BootloaderClassifier {

    /**
     * 纯函数：把 bootloader 状态转成本项目的检查项结果。
     *
     * - 已解锁（flash.locked=0）或 verifiedbootstate=orange/red → 命中（强证据）
     * - verifiedbootstate=yellow → 命中（中等证据：锁定了但用自定义密钥）
     * - 已锁定且 green → 未发现
     * - 读不到任何值 → 无法检查（**不能**当作「未发现」）
     */
    fun assess(info: BootloaderInfo, id: String = RootCheckIds.BOOTLOADER_LOCK): RootCheckResult {
        val titleName = "Bootloader 锁 / 验证启动状态"
        val implementation = "本项目读取 /proc/cmdline 与 /proc/bootconfig（公开文件，无需权限）"

        val state = info.verifiedBootState?.lowercase()
        val locked = info.flashLocked

        val unlocked = locked == false ||
            state == "orange" ||
            state == "red"
        val customKey = state == "yellow"
        val lockedOk = locked == true && state == "green"

        return when {
            info.source.isEmpty() || (state == null && locked == null) -> RootCheckResult(
                id = id,
                title = titleName,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "读取不到 bootloader 锁状态：" +
                    BootloaderStateParser.describe(info) + "。本项未执行，不能当作「未发现」。",
                implementation = implementation
            )
            unlocked -> RootCheckResult(
                id = id,
                title = titleName,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "bootloader 处于已解锁或未通过验证的状态（" +
                    BootloaderStateParser.describe(info) + "）。" +
                    "已解锁的 bootloader 意味着系统镜像可以被任意替换，是 root 的典型前提。",
                implementation = implementation
            )
            customKey -> RootCheckResult(
                id = id,
                title = titleName,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.MEDIUM,
                evidence = "bootloader 已用**自定义密钥**锁定（verifiedbootstate=yellow），" +
                    "说明系统镜像不是厂商官方签名的版本。" + BootloaderStateParser.describe(info) + "。",
                implementation = implementation
            )
            lockedOk -> RootCheckResult(
                id = id,
                title = titleName,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "bootloader 已锁定，验证启动为 green。" + BootloaderStateParser.describe(info) + "。",
                implementation = implementation
            )
            else -> RootCheckResult(
                id = id,
                title = titleName,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "读到的值不足以判断锁状态（既不满足已解锁，也不满足已锁定且 green）：" +
                    BootloaderStateParser.describe(info) + "。按「无法检查」记录，不当成「未发现」。",
                implementation = implementation
            )
        }
    }
}
