package com.dsh.secmonitor.core

import java.math.BigInteger

/**
 * Android Keystore 硬件密钥证明（Key Attestation）ASN.1 DER 纯逻辑解析器。
 *
 * Android 7.0（API 24）起支持通过 AndroidKeyStore 生成带 challenge 的临时密钥对，
 * 系统 TEE / StrongBox 会签发证书链，并在叶子证书中写入扩展 OID `1.3.6.1.4.1.11129.2.1.17`。
 * 该扩展的 `KeyDescription` SEQUENCE 包含：
 * - `attestationVersion` (INTEGER)
 * - `attestationSecurityLevel` (ENUMERATED: 0=Software, 1=TrustedEnvironment, 2=StrongBox)
 * - `keymasterVersion` (INTEGER)
 * - `keymasterSecurityLevel` (ENUMERATED)
 * - `teeEnforced` AuthorizationList -> tag [704] `RootOfTrust` SEQUENCE:
 *   - `verifiedBootKey` (OCTET STRING)
 *   - `deviceLocked` (BOOLEAN)
 *   - `verifiedBootState` (ENUMERATED: 0=Verified, 1=SelfSigned, 2=Unverified, 3=Failed)
 *
 * 无需任何权限，且由 TEE/StrongBox 生成，是现代 Android 上比单纯读 `/proc/cmdline` 更难伪造的校验点。
 */
object KeyAttestationParser {

    /** Android Key Attestation X.509 Extension OID. */
    const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

    enum class SecurityLevel(val code: Int, val label: String) {
        SOFTWARE(0, "软件级（Software，非硬件隔离）"),
        TRUSTED_ENVIRONMENT(1, "硬件 TEE（TrustedEnvironment）"),
        STRONGBOX(2, "独立安全芯片（StrongBox）"),
        UNKNOWN(-1, "未知");

        companion object {
            fun fromCode(code: Int): SecurityLevel = values().firstOrNull { it.code == code } ?: UNKNOWN
        }
    }

    enum class VerifiedBootState(val code: Int, val label: String) {
        VERIFIED(0, "Verified（已锁定且通过官方验证）"),
        SELF_SIGNED(1, "SelfSigned（已锁定但使用自定义签名密钥）"),
        UNVERIFIED(2, "Unverified（Bootloader 已解锁 / 未验证）"),
        FAILED(3, "Failed（验证启动失败）"),
        UNKNOWN(-1, "未知");

        companion object {
            fun fromCode(code: Int): VerifiedBootState = values().firstOrNull { it.code == code } ?: UNKNOWN
        }
    }

    data class RootOfTrust(
        val deviceLocked: Boolean,
        val verifiedBootState: VerifiedBootState,
        val verifiedBootKeyHex: String?
    )

    data class AttestationInfo(
        val attestationVersion: Int,
        val attestationSecurityLevel: SecurityLevel,
        val keymasterVersion: Int,
        val keymasterSecurityLevel: SecurityLevel,
        val rootOfTrust: RootOfTrust?,
        val certChainLength: Int
    )

    /**
     * 解析 `X509Certificate.getExtensionValue(ATTESTATION_OID)` 返回的字节数组。
     * 注意：标准 JDK/Android `getExtensionValue` 会把扩展内容包在一层 DER OCTET STRING 里，
     * 本方法同时兼容「带外层 OCTET STRING」和「裸 KeyDescription SEQUENCE」两种输入。
     */
    fun parseExtensionBytes(rawBytes: ByteArray, certChainLength: Int = 1): AttestationInfo? {
        if (rawBytes.isEmpty()) return null
        val outer = readElement(rawBytes, 0, rawBytes.size) ?: return null
        val seqBytes: ByteArray
        val seqStart: Int
        val seqEnd: Int

        if (outer.tagClass == TAG_CLASS_UNIVERSAL && outer.tagNumber == TAG_OCTET_STRING) {
            val inner = readElement(rawBytes, outer.contentStart, outer.contentEnd) ?: return null
            if (inner.tagClass != TAG_CLASS_UNIVERSAL || inner.tagNumber != TAG_SEQUENCE) return null
            seqBytes = rawBytes
            seqStart = inner.contentStart
            seqEnd = inner.contentEnd
        } else if (outer.tagClass == TAG_CLASS_UNIVERSAL && outer.tagNumber == TAG_SEQUENCE) {
            seqBytes = rawBytes
            seqStart = outer.contentStart
            seqEnd = outer.contentEnd
        } else {
            return null
        }

        val children = readChildren(seqBytes, seqStart, seqEnd)
        // KeyDescription 至少包含前 8 个字段（version, secLevel, kmVersion, kmSecLevel, challenge, uniqueId, swEnforced, teeEnforced）
        if (children.size < 8) return null

        val attestationVersion = decodeInt(seqBytes, children[0]) ?: return null
        val attestationSecLevel = SecurityLevel.fromCode(decodeInt(seqBytes, children[1]) ?: -1)
        val keymasterVersion = decodeInt(seqBytes, children[2]) ?: return null
        val keymasterSecLevel = SecurityLevel.fromCode(decodeInt(seqBytes, children[3]) ?: -1)

        // 先从 teeEnforced（索引 7）查找 tag 704 RootOfTrust，找不到再兜底查 softwareEnforced（索引 6）
        val teeRot = findRootOfTrust(seqBytes, children[7])
        val rot = teeRot ?: findRootOfTrust(seqBytes, children[6])

        return AttestationInfo(
            attestationVersion = attestationVersion,
            attestationSecurityLevel = attestationSecLevel,
            keymasterVersion = keymasterVersion,
            keymasterSecurityLevel = keymasterSecLevel,
            rootOfTrust = rot,
            certChainLength = certChainLength
        )
    }

    private fun findRootOfTrust(buf: ByteArray, authListElement: DerElement): RootOfTrust? {
        if (authListElement.tagClass != TAG_CLASS_UNIVERSAL || authListElement.tagNumber != TAG_SEQUENCE) {
            return null
        }
        val fields = readChildren(buf, authListElement.contentStart, authListElement.contentEnd)
        val rotWrapper = fields.firstOrNull {
            it.tagClass == TAG_CLASS_CONTEXT && it.tagNumber == TAG_ROOT_OF_TRUST
        } ?: return null

        val rotSeq = readElement(buf, rotWrapper.contentStart, rotWrapper.contentEnd) ?: return null
        if (rotSeq.tagClass != TAG_CLASS_UNIVERSAL || rotSeq.tagNumber != TAG_SEQUENCE) return null
        val rotFields = readChildren(buf, rotSeq.contentStart, rotSeq.contentEnd)
        if (rotFields.size < 3) return null

        val bootKeyElem = rotFields[0]
        val bootKeyHex = if (bootKeyElem.tagClass == TAG_CLASS_UNIVERSAL && bootKeyElem.tagNumber == TAG_OCTET_STRING) {
            val len = (bootKeyElem.contentEnd - bootKeyElem.contentStart).coerceAtMost(8)
            if (len > 0) {
                buildString {
                    for (i in 0 until len) {
                        append(String.format("%02x", buf[bootKeyElem.contentStart + i].toInt() and 0xFF))
                    }
                    if (bootKeyElem.contentEnd - bootKeyElem.contentStart > 8) append("…")
                }
            } else {
                null
            }
        } else {
            null
        }

        val lockedElem = rotFields[1]
        if (lockedElem.tagClass != TAG_CLASS_UNIVERSAL || lockedElem.tagNumber != TAG_BOOLEAN) return null
        if (lockedElem.contentEnd <= lockedElem.contentStart) return null
        val deviceLocked = buf[lockedElem.contentStart].toInt() != 0

        val stateCode = decodeInt(buf, rotFields[2]) ?: -1
        return RootOfTrust(
            deviceLocked = deviceLocked,
            verifiedBootState = VerifiedBootState.fromCode(stateCode),
            verifiedBootKeyHex = bootKeyHex
        )
    }

    // ---- 轻量 DER 读取实现 ----

    private const val TAG_CLASS_UNIVERSAL = 0
    private const val TAG_CLASS_CONTEXT = 2
    private const val TAG_BOOLEAN = 1
    private const val TAG_INTEGER = 2
    private const val TAG_OCTET_STRING = 4
    private const val TAG_ENUMERATED = 10
    private const val TAG_SEQUENCE = 16
    private const val TAG_ROOT_OF_TRUST = 704

    private data class DerElement(
        val tagClass: Int,
        val constructed: Boolean,
        val tagNumber: Int,
        val contentStart: Int,
        val contentEnd: Int
    )

    private fun readChildren(buf: ByteArray, start: Int, end: Int): List<DerElement> {
        val list = ArrayList<DerElement>()
        var offset = start
        while (offset < end) {
            val elem = readElement(buf, offset, end) ?: break
            list += elem
            if (elem.contentEnd <= offset) break
            offset = elem.contentEnd
        }
        return list
    }

    private fun readElement(buf: ByteArray, offset: Int, limit: Int): DerElement? {
        if (offset >= limit) return null
        var pos = offset
        val first = buf[pos++].toInt() and 0xFF
        val tagClass = (first ushr 6) and 0x03
        val constructed = (first and 0x20) != 0
        var tagNumber = first and 0x1F
        if (tagNumber == 0x1F) {
            tagNumber = 0
            var count = 0
            while (pos < limit) {
                val b = buf[pos++].toInt() and 0xFF
                tagNumber = (tagNumber shl 7) or (b and 0x7F)
                count++
                if (count > 4) return null
                if ((b and 0x80) == 0) break
            }
        }
        if (pos >= limit) return null
        val lenByte = buf[pos++].toInt() and 0xFF
        val length: Int
        if ((lenByte and 0x80) == 0) {
            length = lenByte
        } else {
            val numBytes = lenByte and 0x7F
            if (numBytes == 0 || numBytes > 4 || pos + numBytes > limit) return null
            var acc = 0
            for (i in 0 until numBytes) {
                acc = (acc shl 8) or (buf[pos++].toInt() and 0xFF)
            }
            length = acc
        }
        if (length < 0 || pos + length > limit) return null
        return DerElement(
            tagClass = tagClass,
            constructed = constructed,
            tagNumber = tagNumber,
            contentStart = pos,
            contentEnd = pos + length
        )
    }

    private fun decodeInt(buf: ByteArray, elem: DerElement): Int? {
        if (elem.tagClass != TAG_CLASS_UNIVERSAL) return null
        if (elem.tagNumber != TAG_INTEGER && elem.tagNumber != TAG_ENUMERATED) return null
        val len = elem.contentEnd - elem.contentStart
        if (len <= 0 || len > 8) return null
        val slice = buf.copyOfRange(elem.contentStart, elem.contentEnd)
        return try {
            BigInteger(slice).toInt()
        } catch (t: Throwable) {
            null
        }
    }
}

/** 纯函数：把硬件 Key Attestation 证明结果转换为 Root 检查项结论。 */
object KeyAttestationClassifier {

    private const val TITLE = "硬件密钥证明（Key Attestation / RootOfTrust）"
    private const val IMPL = "AndroidKeyStore 临时密钥证明扩展（OID 1.3.6.1.4.1.11129.2.1.17，无需权限）"

    fun assess(
        info: KeyAttestationParser.AttestationInfo?,
        errorNote: String? = null
    ): RootCheckResult {
        if (info == null) {
            return RootCheckResult(
                id = RootCheckIds.KEY_ATTESTATION,
                title = TITLE,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "当前设备无法获取或解析硬件密钥证明" +
                    (if (!errorNote.isNullOrBlank()) "（$errorNote）" else "") +
                    "。旧设备、模拟器或部分未预置证明密钥的固件不支持此项，按「无法检查」记录。",
                implementation = IMPL
            )
        }

        val rot = info.rootOfTrust
        val levelSummary = "证明级别=${info.attestationSecurityLevel.label} · " +
            "Keymaster 级别=${info.keymasterSecurityLevel.label} · " +
            "版本 v${info.attestationVersion} · 证书链 ${info.certChainLength} 级"

        if (rot == null) {
            val softwareOnly = info.attestationSecurityLevel == KeyAttestationParser.SecurityLevel.SOFTWARE
            return RootCheckResult(
                id = RootCheckIds.KEY_ATTESTATION,
                title = TITLE,
                group = RootCheckGroup.ROOT,
                status = if (softwareOnly) RootCheckStatus.HIT else RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.MEDIUM,
                evidence = if (softwareOnly) {
                    "密钥证明仅运行在软件级（非 TEE/StrongBox），且缺少 RootOfTrust 字段（$levelSummary）。" +
                        "常见于模拟器、虚拟环境或硬件可信执行环境异常的设备。"
                } else {
                    "成功读取密钥证明，但证书扩展中未包含 RootOfTrust 字段（$levelSummary），无法据此判断锁状态。"
                },
                implementation = IMPL
            )
        }

        val rotSummary = "deviceLocked=${rot.deviceLocked} · " +
            "verifiedBootState=${rot.verifiedBootState.label}" +
            (rot.verifiedBootKeyHex?.let { " · bootKey=$it" } ?: "") +
            " · $levelSummary"

        return when {
            !rot.deviceLocked ||
                rot.verifiedBootState == KeyAttestationParser.VerifiedBootState.UNVERIFIED ||
                rot.verifiedBootState == KeyAttestationParser.VerifiedBootState.FAILED -> RootCheckResult(
                id = RootCheckIds.KEY_ATTESTATION,
                title = TITLE,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.STRONG,
                evidence = "TEE / 密钥证明报告 Bootloader 已解锁或验证启动未通过（$rotSummary）。" +
                    "该信息来自底层密钥证明证书，比普通系统属性更难伪造。",
                implementation = IMPL
            )

            rot.verifiedBootState == KeyAttestationParser.VerifiedBootState.SELF_SIGNED -> RootCheckResult(
                id = RootCheckIds.KEY_ATTESTATION,
                title = TITLE,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.MEDIUM,
                evidence = "密钥证明报告设备使用自定义签名密钥（SelfSigned）（$rotSummary），说明镜像非厂商官方签名。",
                implementation = IMPL
            )

            info.attestationSecurityLevel == KeyAttestationParser.SecurityLevel.SOFTWARE -> RootCheckResult(
                id = RootCheckIds.KEY_ATTESTATION,
                title = TITLE,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.HIT,
                strength = RootCheckStrength.MEDIUM,
                evidence = "虽然 RootOfTrust 显示锁定，但密钥证明仅由软件实现（非 TEE/StrongBox）（$rotSummary），可信度大幅下降。",
                implementation = IMPL
            )

            rot.deviceLocked && rot.verifiedBootState == KeyAttestationParser.VerifiedBootState.VERIFIED -> RootCheckResult(
                id = RootCheckIds.KEY_ATTESTATION,
                title = TITLE,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.CLEAR,
                strength = RootCheckStrength.STRONG,
                evidence = "硬件密钥证明确认设备已锁定且通过官方验证启动（$rotSummary）。" +
                    "注意：本项只验证本地扩展字段，未联网校验 Google 根证书吊销列表（CRL）。",
                implementation = IMPL
            )

            else -> RootCheckResult(
                id = RootCheckIds.KEY_ATTESTATION,
                title = TITLE,
                group = RootCheckGroup.ROOT,
                status = RootCheckStatus.UNAVAILABLE,
                strength = RootCheckStrength.STRONG,
                evidence = "硬件密钥证明返回的 VerifiedBootState 为未知值（$rotSummary），按「无法检查」记录。",
                implementation = IMPL
            )
        }
    }
}
