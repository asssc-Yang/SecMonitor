package com.dsh.secmonitor

import com.dsh.secmonitor.core.RootCheckStatus
import com.dsh.secmonitor.core.RootCheckStrength
import com.dsh.secmonitor.core.RootParsers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Root / KernelSU / Xposed / LSPosed / Zygisk 深度解析器单元测试。
 */
class RootParsersTest {

    @Test
    fun parsesGetpropBulkOutput() {
        val raw = """
            [ro.debuggable]: [0]
            [ro.secure]: [1]
            [ro.build.tags]: [release-keys]
            [empty.prop]: []
            malformed line
        """.trimIndent()
        val map = RootParsers.parseGetpropOutput(raw)
        assertEquals("0", map["ro.debuggable"])
        assertEquals("1", map["ro.secure"])
        assertEquals("release-keys", map["ro.build.tags"])
        assertEquals("", map["empty.prop"])
    }

    @Test
    fun kernelVersionDetectsKernelSuAndGithubCiBuilder() {
        val ksu = RootParsers.assessKernelVersion(
            "Linux version 6.1.75-android14-11-KernelSU (runner@fv-az123) #1 SMP PREEMPT",
            "6.1.75-android14-11-KernelSU"
        )
        assertEquals(RootCheckStatus.HIT, ksu.status)
        assertEquals(RootCheckStrength.STRONG, ksu.strength)
        assertTrue(ksu.evidence.contains("KernelSU"))

        val ci = RootParsers.assessKernelVersion(
            "Linux version 5.15.148-android13-8-g123456 (runner@fv-az999) #1 SMP PREEMPT"
        )
        assertEquals(RootCheckStatus.HIT, ci.status)
        assertEquals(RootCheckStrength.MEDIUM, ci.strength)

        val oem = RootParsers.assessKernelVersion(
            "Linux version 6.1.75-android14-11-g987654-ab12345 (build-user@build-host) #1 SMP PREEMPT"
        )
        assertEquals(RootCheckStatus.CLEAR, oem.status)
    }

    @Test
    fun selinuxPermissiveIsStrongHitAndUnreadableIsUnavailable() {
        val permissive = RootParsers.assessSelinux("0", null)
        assertEquals(RootCheckStatus.HIT, permissive.status)
        assertEquals(RootCheckStrength.STRONG, permissive.strength)

        val enforcing = RootParsers.assessSelinux(null, "Enforcing\n")
        assertEquals(RootCheckStatus.CLEAR, enforcing.status)

        val unknown = RootParsers.assessSelinux(null, "")
        assertEquals(RootCheckStatus.UNAVAILABLE, unknown.status)
    }

    @Test
    fun procMapsDetectsFridaLspAndNonJitMemfdWhileIgnoringJitCache() {
        val maps = """
            7a100000-7a200000 r-xp 00000000 fd:00 1234 /system/lib64/libc.so
            7b100000-7b200000 r-xp 00000000 fd:00 5678 /data/local/tmp/re.frida.server/frida-agent-64.so
            7c100000-7c200000 r-xp 00000000 fd:00 9012 /data/adb/lspd/liblsposed.so
        """.trimIndent()
        val hit = RootParsers.assessProcMaps(maps)
        assertEquals(RootCheckStatus.HIT, hit.status)
        assertEquals(RootCheckStrength.STRONG, hit.strength)
        assertTrue(hit.evidence.contains("Frida"))
        assertTrue(hit.evidence.contains("LSPosed"))

        val memfdHit = RootParsers.assessProcMaps(
            "7d000000-7d010000 r-xp 00000000 00:01 111 /memfd:lsplant_stub (deleted)\n"
        )
        assertEquals(RootCheckStatus.HIT, memfdHit.status)
        assertEquals(RootCheckStrength.STRONG, memfdHit.strength)

        val benignJit = RootParsers.assessProcMaps(
            """
            7a100000-7a200000 r-xp 00000000 fd:00 1234 /system/lib64/libc.so
            7e000000-7e100000 r-xp 00000000 00:01 222 /memfd:jit-cache (deleted)
            """.trimIndent()
        )
        assertEquals(RootCheckStatus.CLEAR, benignJit.status)
    }

    @Test
    fun smapsDetectsInlineHooksInLibartAndZygoteSharedDirty() {
        val hookedSmaps = """
            7a100000-7a600000 r-xp 00000000 fd:00 100 /apex/com.android.art/lib64/libart.so
            Size:               5120 kB
            Shared_Clean:       5112 kB
            Shared_Dirty:          4 kB
            Private_Clean:         0 kB
            Private_Dirty:         4 kB
            7b100000-7b200000 r-xp 00000000 fd:00 200 /apex/com.android.runtime/lib64/bionic/libc.so
            Size:               1024 kB
            Shared_Clean:       1024 kB
            Shared_Dirty:          0 kB
            Private_Clean:         0 kB
            Private_Dirty:         0 kB
        """.trimIndent()
        val hit = RootParsers.assessSmapsInlineHooks(hookedSmaps)
        assertEquals(RootCheckStatus.HIT, hit.status)
        assertEquals(RootCheckStrength.STRONG, hit.strength)
        assertTrue(hit.evidence.contains("libart.so"))
        assertTrue(hit.evidence.contains("Private_Dirty=4"))
        assertTrue(hit.evidence.contains("Shared_Dirty=4"))

        val cleanSmaps = """
            7a100000-7a600000 r-xp 00000000 fd:00 100 /apex/com.android.art/lib64/libart.so
            Size:               5120 kB
            Shared_Clean:       5120 kB
            Shared_Dirty:          0 kB
            Private_Clean:         0 kB
            Private_Dirty:         0 kB
            7a600000-7a620000 rw-p 00500000 fd:00 100 /apex/com.android.art/lib64/libart.so
            Private_Dirty:        32 kB
        """.trimIndent()
        assertEquals(RootCheckStatus.CLEAR, RootParsers.assessSmapsInlineHooks(cleanSmaps).status)
    }

    @Test
    fun mountTableDetectsKernelSuMountInfoAndSubpathOverlayFs() {
        val ksuMountInfo = """
            101 50 0:42 / /system/priv-app ro,relatime - overlay KSU lowerdir=/data/adb/modules/mod/system/priv-app:/system/priv-app
            102 50 253:0 / /system ro,seclabel,relatime - erofs /dev/block/dm-0 ro
        """.trimIndent()
        val ksuHit = RootParsers.assessMountTable(ksuMountInfo, null)
        assertEquals(RootCheckStatus.HIT, ksuHit.status)
        assertEquals(RootCheckStrength.STRONG, ksuHit.strength)
        assertTrue(ksuHit.evidence.contains("KSU"))

        val magiskMounts = """
            /dev/block/dm-0 /system ext4 ro,seclabel,relatime 0 0
            magisk /sbin tmpfs rw,seclabel,mode=755 0 0
            tmpfs /system/bin tmpfs rw,seclabel 0 0
        """.trimIndent()
        val strong = RootParsers.assessMountTable(null, magiskMounts)
        assertEquals(RootCheckStatus.HIT, strong.status)
        assertEquals(RootCheckStrength.STRONG, strong.strength)

        val cleanMountInfo = """
            102 50 253:0 / /system ro,seclabel,relatime - erofs /dev/block/dm-0 ro
            103 50 253:1 / /vendor ro,seclabel,relatime - erofs /dev/block/dm-1 ro
        """.trimIndent()
        assertEquals(RootCheckStatus.CLEAR, RootParsers.assessMountTable(cleanMountInfo, null).status)
    }

    @Test
    fun systemPropertiesAnalyzerCatchesDebuggableAndUnlockedVbmeta() {
        val bad = RootParsers.assessSystemProperties(
            mapOf(
                "ro.debuggable" to "1",
                "ro.secure" to "1",
                "ro.boot.vbmeta.device_state" to "unlocked"
            )
        )
        assertEquals(RootCheckStatus.HIT, bad.status)
        assertEquals(RootCheckStrength.STRONG, bad.strength)
        assertTrue(bad.evidence.contains("ro.debuggable=1"))
        assertTrue(bad.evidence.contains("unlocked"))

        val clean = RootParsers.assessSystemProperties(
            mapOf(
                "ro.debuggable" to "0",
                "ro.secure" to "1",
                "ro.build.type" to "user",
                "ro.build.tags" to "release-keys"
            )
        )
        assertEquals(RootCheckStatus.CLEAR, clean.status)
    }

    @Test
    fun tracerPidParsesZeroAndNonZero() {
        val traced = RootParsers.assessTracerPid("Name:\tsecmonitor\nPid:\t1234\nTracerPid:\t9999\n")
        assertEquals(RootCheckStatus.HIT, traced.status)
        assertTrue(traced.evidence.contains("9999"))

        val clean = RootParsers.assessTracerPid("Name:\tsecmonitor\nTracerPid:\t0\n")
        assertEquals(RootCheckStatus.CLEAR, clean.status)

        val missing = RootParsers.assessTracerPid(null)
        assertEquals(RootCheckStatus.UNAVAILABLE, missing.status)
    }

    @Test
    fun fridaAndOpenFdsDetectInjectionArtifacts() {
        val byThread = RootParsers.assessFridaRuntime(listOf("main", "gum-js-loop", "RenderThread"), null)
        assertEquals(RootCheckStatus.HIT, byThread.status)
        assertTrue(byThread.evidence.contains("gum-js-loop"))

        val byPort = RootParsers.assessFridaRuntime(
            listOf("main"),
            listOf("   0: 0100007F:69A2 00000000:0000 0A 00000000:00000000")
        )
        assertEquals(RootCheckStatus.HIT, byPort.status)
        assertTrue(byPort.evidence.contains("27042"))

        val clean = RootParsers.assessFridaRuntime(listOf("main", "Binder:123_1"), emptyList())
        assertEquals(RootCheckStatus.CLEAR, clean.status)

        val fdHit = RootParsers.assessOpenFds(listOf("/dev/null", "/data/adb/lspd/daemon.sock"))
        assertEquals(RootCheckStatus.HIT, fdHit.status)
        assertEquals(RootCheckStatus.CLEAR, RootParsers.assessOpenFds(listOf("/dev/null", "/dev/binder")).status)
    }

    @Test
    fun activeSuProbeRespectsOptInFlag() {
        val disabled = RootParsers.assessActiveSuProbe(
            probeAllowed = false,
            suVersionOutput = null,
            suIdOutput = null,
            suDeniedByManager = false,
            errorNote = null
        )
        assertEquals(RootCheckStatus.UNAVAILABLE, disabled.status)
        assertTrue(disabled.enhancedOnly)

        val confirmed = RootParsers.assessActiveSuProbe(
            probeAllowed = true,
            suVersionOutput = "27.0:MAGISKSU",
            suIdOutput = "uid=0(root) gid=0(root)",
            suDeniedByManager = false,
            errorNote = null
        )
        assertEquals(RootCheckStatus.HIT, confirmed.status)
        assertEquals(RootCheckStrength.STRONG, confirmed.strength)
        assertTrue(confirmed.evidence.contains("uid=0"))

        val denied = RootParsers.assessActiveSuProbe(
            probeAllowed = true,
            suVersionOutput = null,
            suIdOutput = null,
            suDeniedByManager = true,
            errorNote = null
        )
        assertEquals(RootCheckStatus.HIT, denied.status)
    }
}
