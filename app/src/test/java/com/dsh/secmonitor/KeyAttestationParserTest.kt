package com.dsh.secmonitor

import com.dsh.secmonitor.core.KeyAttestationClassifier
import com.dsh.secmonitor.core.KeyAttestationParser
import com.dsh.secmonitor.core.RootCheckStatus
import com.dsh.secmonitor.core.RootCheckStrength
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * 硬件密钥证明（Key Attestation）ASN.1 DER 解析与分类单元测试。
 */
class KeyAttestationParserTest {

    // ---- 轻量 DER 构造辅助 ----

    private fun derLength(len: Int): ByteArray {
        if (len < 128) return byteArrayOf(len.toByte())
        val bytes = ArrayList<Byte>()
        var v = len
        while (v > 0) {
            bytes.add(0, (v and 0xFF).toByte())
            v = v ushr 8
        }
        val out = ByteArray(1 + bytes.size)
        out[0] = (0x80 or bytes.size).toByte()
        bytes.forEachIndexed { idx, b -> out[idx + 1] = b }
        return out
    }

    private fun derElem(tagBytes: ByteArray, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tagBytes)
        out.write(derLength(content.size))
        out.write(content)
        return out.toByteArray()
    }

    private fun derInt(value: Int) = derElem(byteArrayOf(0x02), byteArrayOf(value.toByte()))
    private fun derEnum(value: Int) = derElem(byteArrayOf(0x0A), byteArrayOf(value.toByte()))
    private fun derBool(value: Boolean) = derElem(byteArrayOf(0x01), byteArrayOf(if (value) 0xFF.toByte() else 0x00))
    private fun derOctet(bytes: ByteArray) = derElem(byteArrayOf(0x04), bytes)
    private fun derSeq(vararg items: ByteArray): ByteArray {
        val body = ByteArrayOutputStream()
        items.forEach { body.write(it) }
        return derElem(byteArrayOf(0x30), body.toByteArray())
    }

    /** Context-specific constructed tag [704] = 0xBF 0x85 0x40 (704 = 5*128 + 64). */
    private fun derRootOfTrustTag(rotSeq: ByteArray): ByteArray =
        derElem(byteArrayOf(0xBF.toByte(), 0x85.toByte(), 0x40), rotSeq)

    private fun buildKeyDescriptionExt(
        attestationVersion: Int = 4,
        attestationSecLevel: Int = 1,
        kmVersion: Int = 4,
        kmSecLevel: Int = 1,
        deviceLocked: Boolean = true,
        verifiedBootState: Int = 0,
        wrapInOctetString: Boolean = true,
        includeRot: Boolean = true
    ): ByteArray {
        val rotSeq = derSeq(
            derOctet(byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0xDD.toByte())),
            derBool(deviceLocked),
            derEnum(verifiedBootState)
        )
        val swEnforced = derSeq()
        val teeEnforced = if (includeRot) derSeq(derRootOfTrustTag(rotSeq)) else derSeq()

        val keyDesc = derSeq(
            derInt(attestationVersion),
            derEnum(attestationSecLevel),
            derInt(kmVersion),
            derEnum(kmSecLevel),
            derOctet("challenge".toByteArray()),
            derOctet(ByteArray(0)),
            swEnforced,
            teeEnforced
        )
        return if (wrapInOctetString) derOctet(keyDesc) else keyDesc
    }

    @Test
    fun parsesLockedVerifiedTeeAttestationAsClear() {
        val raw = buildKeyDescriptionExt(
            attestationSecLevel = 1,
            deviceLocked = true,
            verifiedBootState = 0
        )
        val info = KeyAttestationParser.parseExtensionBytes(raw, certChainLength = 4)
        assertNotNull(info)
        assertEquals(KeyAttestationParser.SecurityLevel.TRUSTED_ENVIRONMENT, info!!.attestationSecurityLevel)
        assertNotNull(info.rootOfTrust)
        assertTrue(info.rootOfTrust!!.deviceLocked)
        assertEquals(KeyAttestationParser.VerifiedBootState.VERIFIED, info.rootOfTrust!!.verifiedBootState)
        assertEquals("aabbccdd", info.rootOfTrust!!.verifiedBootKeyHex)

        val res = KeyAttestationClassifier.assess(info)
        assertEquals(RootCheckStatus.CLEAR, res.status)
        assertTrue(res.evidence.contains("已锁定"))
    }

    @Test
    fun unlockedBootloaderInTeeIsStrongHit() {
        val raw = buildKeyDescriptionExt(
            attestationSecLevel = 2, // StrongBox
            deviceLocked = false,
            verifiedBootState = 2 // UNVERIFIED
        )
        val info = KeyAttestationParser.parseExtensionBytes(raw, certChainLength = 3)
        assertNotNull(info)
        assertFalse(info!!.rootOfTrust!!.deviceLocked)
        assertEquals(KeyAttestationParser.SecurityLevel.STRONGBOX, info.attestationSecurityLevel)

        val res = KeyAttestationClassifier.assess(info)
        assertEquals(RootCheckStatus.HIT, res.status)
        assertEquals(RootCheckStrength.STRONG, res.strength)
        assertTrue(res.evidence.contains("已解锁"))
    }

    @Test
    fun selfSignedBootStateIsMediumHit() {
        val raw = buildKeyDescriptionExt(
            deviceLocked = true,
            verifiedBootState = 1 // SELF_SIGNED
        )
        val info = KeyAttestationParser.parseExtensionBytes(raw)
        val res = KeyAttestationClassifier.assess(info)
        assertEquals(RootCheckStatus.HIT, res.status)
        assertEquals(RootCheckStrength.MEDIUM, res.strength)
        assertTrue(res.evidence.contains("SelfSigned"))
    }

    @Test
    fun softwareOnlyAttestationIsMediumHit() {
        val raw = buildKeyDescriptionExt(
            attestationSecLevel = 0, // SOFTWARE
            deviceLocked = true,
            verifiedBootState = 0
        )
        val info = KeyAttestationParser.parseExtensionBytes(raw)
        val res = KeyAttestationClassifier.assess(info)
        assertEquals(RootCheckStatus.HIT, res.status)
        assertEquals(RootCheckStrength.MEDIUM, res.strength)
        assertTrue(res.evidence.contains("软件实现"))
    }

    @Test
    fun missingRootOfTrustWithTeeIsUnavailable() {
        val raw = buildKeyDescriptionExt(
            attestationSecLevel = 1,
            includeRot = false,
            wrapInOctetString = false
        )
        val info = KeyAttestationParser.parseExtensionBytes(raw)
        assertNotNull(info)
        assertNull(info!!.rootOfTrust)
        val res = KeyAttestationClassifier.assess(info)
        assertEquals(RootCheckStatus.UNAVAILABLE, res.status)
    }

    @Test
    fun invalidOrNullBytesAreUnavailable() {
        assertNull(KeyAttestationParser.parseExtensionBytes(byteArrayOf(0x01, 0x02)))
        val res = KeyAttestationClassifier.assess(null, "ProviderException")
        assertEquals(RootCheckStatus.UNAVAILABLE, res.status)
        assertTrue(res.evidence.contains("ProviderException"))
    }
}
