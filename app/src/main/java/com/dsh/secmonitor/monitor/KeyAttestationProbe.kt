package com.dsh.secmonitor.monitor

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import com.dsh.secmonitor.core.KeyAttestationClassifier
import com.dsh.secmonitor.core.KeyAttestationParser
import com.dsh.secmonitor.core.RootCheckResult
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

/**
 * Android Keystore 硬件密钥证明（Key Attestation）探针。
 *
 * 生成临时 EC 密钥对（带随机 challenge），读取叶子证书中的 Android 密钥证明扩展
 * `1.3.6.1.4.1.11129.2.1.17`，提取 TEE / StrongBox 报告的 `RootOfTrust`，
 * 读取完毕立即删除临时密钥别名，不在设备残留任何密钥。
 *
 * 公开 API（API 24+），无需任何权限，不发起任何网络请求。
 */
object KeyAttestationProbe {

    private const val TAG = "KeyAttestationProbe"
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val TEMP_ALIAS = "secmonitor_attest_ephemeral"

    fun check(): RootCheckResult {
        var keyStore: KeyStore? = null
        try {
            keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            runCatching {
                if (keyStore.containsAlias(TEMP_ALIAS)) {
                    keyStore.deleteEntry(TEMP_ALIAS)
                }
            }

            val challenge = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val spec = KeyGenParameterSpec.Builder(
                TEMP_ALIAS,
                KeyProperties.PURPOSE_SIGN
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
                .build()

            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE_PROVIDER)
            kpg.initialize(spec)
            kpg.generateKeyPair()

            val chain = keyStore.getCertificateChain(TEMP_ALIAS)
            if (chain.isNullOrEmpty()) {
                return KeyAttestationClassifier.assess(null, "KeyStore 未返回证书链")
            }

            val leaf = chain[0] as? X509Certificate
                ?: return KeyAttestationClassifier.assess(null, "叶子证书不是 X509Certificate")

            val extBytes = leaf.getExtensionValue(KeyAttestationParser.ATTESTATION_OID)
                ?: return KeyAttestationClassifier.assess(null, "叶子证书不含证明扩展（证书链长度=${chain.size}）")

            val info = KeyAttestationParser.parseExtensionBytes(extBytes, chain.size)
            return if (info != null) {
                KeyAttestationClassifier.assess(info)
            } else {
                KeyAttestationClassifier.assess(null, "证明扩展 ASN.1 结构无法解析")
            }
        } catch (t: Throwable) {
            Log.d(TAG, "Key Attestation 不可用：${t.javaClass.simpleName}: ${t.message}")
            return KeyAttestationClassifier.assess(
                null,
                t.javaClass.simpleName + (t.message?.take(60)?.let { "：$it" } ?: "")
            )
        } finally {
            runCatching {
                if (keyStore != null && keyStore.containsAlias(TEMP_ALIAS)) {
                    keyStore.deleteEntry(TEMP_ALIAS)
                }
            }
        }
    }
}
