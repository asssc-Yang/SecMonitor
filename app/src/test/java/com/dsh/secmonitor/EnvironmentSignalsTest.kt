package com.dsh.secmonitor

import com.dsh.secmonitor.core.HookScanner
import com.dsh.secmonitor.core.MultiOpenClassifier
import com.dsh.secmonitor.core.RiskLevel
import com.dsh.secmonitor.core.VirtualEnvClassifier
import com.dsh.secmonitor.core.VpnProxyClassifier
import com.dsh.secmonitor.core.WindowsEnvClassifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 复刻「梆梆风控检查清单」中各项的纯判定测试。
 *
 * 关注的仍然是不谎报：查不到要标 CLEAR 但写明局限，读不到要标 UNAVAILABLE。
 */
class EnvironmentSignalsTest {

    // ---------- /proc/self/maps 注入痕迹 ----------

    @Test
    fun emptyMapsIsNotScanned() {
        val result = HookScanner.scanMaps("")
        assertFalse(result.scanned)
    }

    @Test
    fun cleanMapsHasNoToken() {
        val text = "7f000000-7f001000 r--p 00000000 fd:00 1234 /system/lib64/libc.so\n" +
            "7f001000-7f002000 r-xp 00001000 fd:00 1234 /system/lib64/libc.so"
        val result = HookScanner.scanMaps(text)
        assertTrue(result.scanned)
        assertTrue(result.matchedTokens.isEmpty())
        assertEquals(2, result.totalLines)
    }

    @Test
    fun fridaMappingIsDetectedCaseInsensitively() {
        val text = "7c000000-7c001000 r-xp 00000000 00:00 0 /data/local/tmp/re.frida.server/frida-agent-64.so\n" +
            "7c002000-7c003000 rw-p 00000000 00:00 0 [anon:gum-js-loop]"
        val result = HookScanner.scanMaps(text)
        assertTrue(result.matchedTokens.contains("frida"))
        assertTrue(result.matchedTokens.contains("gum-js-loop"))
        assertTrue(result.sampleLines.isNotEmpty())
    }

    @Test
    fun lsposedAndZygiskTokensAreDetected() {
        val text = "7a000000-7a001000 r-xp 00000000 00:00 0 /data/adb/modules/zygisk_lsposed/lib64/libriru.so"
        val result = HookScanner.scanMaps(text)
        assertTrue(result.matchedTokens.contains("zygisk"))
    }

    // ---------- 应用内虚拟机 ----------

    @Test
    fun cleanVirtualEnvIsStatusNotRisk() {
        val result = VirtualEnvClassifier.assess("/data/user/0/com.dsh.secmonitor", emptyList(), emptyList())
        assertFalse(result.hit)
        assertEquals(RiskLevel.STATUS, result.level)
        assertTrue("必须说明未发现不等于真机", result.detail.contains("不等于一定运行在真机上"))
    }

    @Test
    fun parallelDataDirFlagsVirtualEnv() {
        val result = VirtualEnvClassifier.assess(
            "/data/user/0/com.lbe.parallel/virtual/data/user/0/com.dsh.secmonitor",
            listOf("virtualapp"),
            listOf("io.virtualapp")
        )
        assertTrue(result.hit)
        assertEquals(RiskLevel.POTENTIAL, result.level)
        assertTrue(result.detail.contains("io.virtualapp"))
    }

    // ---------- 多开 ----------

    @Test
    fun multiOpenUsesNoticeAndStaysNeutral() {
        val result = MultiOpenClassifier.assess("/data/user/0/x/dualaid/app", emptyList())
        assertTrue(result.hit)
        assertEquals(RiskLevel.NOTICE, result.level)
        assertTrue("多开是中性功能，文案不能评判", result.detail.contains("中性功能"))
    }

    @Test
    fun multiOpenCleanCase() {
        val result = MultiOpenClassifier.assess("/data/user/0/com.dsh.secmonitor", emptyList())
        assertFalse(result.hit)
        assertTrue(result.detail.contains("不等于一定没有被多开"))
    }

    // ---------- 代理 / VPN ----------

    @Test
    fun proxyOrVpnIsNotice() {
        assertEquals(RiskLevel.STATUS, VpnProxyClassifier.assess(null, emptyList()).level)
        val proxy = VpnProxyClassifier.assess("10.0.0.2", emptyList())
        assertTrue(proxy.hit)
        assertEquals(RiskLevel.NOTICE, proxy.level)
        val vpn = VpnProxyClassifier.assess(null, listOf("tun0"))
        assertTrue(vpn.hit)
        assertTrue(vpn.detail.contains("tun0"))
    }

    // ---------- Windows 安卓环境 ----------

    @Test
    fun normalPhoneIsNotWindowsEnv() {
        val result = WindowsEnvClassifier.assess(
            brand = "Xiaomi", model = "23127PN0CC", hardware = "qcom", manufacturer = "Xiaomi",
            abis = listOf("arm64-v8a", "armeabi-v7a")
        )
        assertFalse(result.hit)
        assertEquals(RiskLevel.STATUS, result.level)
    }

    @Test
    fun wsaModelIsDetected() {
        val result = WindowsEnvClassifier.assess(
            brand = "Windows", model = "Subsystem for Android(TM)", hardware = "windows", manufacturer = "Microsoft",
            abis = listOf("x86_64", "x86")
        )
        assertTrue(result.hit)
        assertEquals(RiskLevel.POTENTIAL, result.level)
        assertTrue(result.detail.contains("Build.MODEL"))
    }

    @Test
    fun pureX86AloneIsEnough() {
        val result = WindowsEnvClassifier.assess(
            brand = "unknown", model = "unknown", hardware = "unknown", manufacturer = "unknown",
            abis = listOf("x86_64")
        )
        assertTrue(result.hit)
        assertTrue(result.detail.contains("ABI"))
    }
}
