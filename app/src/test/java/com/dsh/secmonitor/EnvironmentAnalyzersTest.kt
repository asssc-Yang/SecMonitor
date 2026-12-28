package com.dsh.secmonitor

import com.dsh.secmonitor.core.EnhancedPermissions
import com.dsh.secmonitor.core.EnvCheckStatus
import com.dsh.secmonitor.core.EnvCheckStrength
import com.dsh.secmonitor.core.EnvironmentAnalyzers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 虚拟化环境深度分析器与增强模式权限逻辑单元测试。
 */
class EnvironmentAnalyzersTest {

    @Test
    fun buildKeywordMatchingAvoidsKnoxAndCandyFalsePositives() {
        assertTrue(EnvironmentAnalyzers.matchesBuildValue("samsung/knox_device/release-keys").isEmpty())
        assertTrue(EnvironmentAnalyzers.matchesBuildValue("xiaomi/candy/handy_user").isEmpty())
        assertTrue(EnvironmentAnalyzers.matchesBuildValue("nox_emulator").contains("nox"))
        assertTrue(EnvironmentAnalyzers.matchesBuildValue("google/sdk_gphone64_arm64/emu64a").contains("sdk_gphone"))
    }

    @Test
    fun gpuRendererDetectsSwiftShaderAndAllowsHardwareAngle() {
        val emu = EnvironmentAnalyzers.assessGpuRenderer(
            renderer = "Android Emulator OpenGL ES Translator (SwiftShader)",
            vendor = "Google (Google)",
            version = "OpenGL ES 3.0"
        )
        assertEquals(EnvCheckStatus.HIT, emu.status)
        assertEquals(EnvCheckStrength.STRONG, emu.strength)

        val desktop = EnvironmentAnalyzers.assessGpuRenderer(
            renderer = "NVIDIA GeForce RTX 4060",
            vendor = "NVIDIA",
            version = "OpenGL ES 3.2"
        )
        assertEquals(EnvCheckStatus.HIT, desktop.status)
        assertEquals(EnvCheckStrength.MEDIUM, desktop.strength)

        val realPhone = EnvironmentAnalyzers.assessGpuRenderer(
            renderer = "Adreno (TM) 740",
            vendor = "Qualcomm",
            version = "OpenGL ES 3.2"
        )
        assertEquals(EnvCheckStatus.CLEAR, realPhone.status)

        val realAngle = EnvironmentAnalyzers.assessGpuRenderer(
            renderer = "ANGLE (Qualcomm, Adreno (TM) 750, OpenGL ES 3.2)",
            vendor = "Google Inc. (Qualcomm)",
            version = "OpenGL ES 3.2"
        )
        assertEquals(EnvCheckStatus.CLEAR, realAngle.status)
    }

    @Test
    fun qemuPropsDetectsQemuAndNativeBridgeWithoutAngleFalsePositive() {
        val qemu = EnvironmentAnalyzers.assessQemuProperties(
            mapOf("ro.kernel.qemu" to "1", "ro.boot.hardware" to "ranchu")
        )
        assertEquals(EnvCheckStatus.HIT, qemu.status)
        assertEquals(EnvCheckStrength.STRONG, qemu.strength)

        val houdini = EnvironmentAnalyzers.assessQemuProperties(
            mapOf("ro.dalvik.vm.native.bridge" to "libhoudini.so")
        )
        assertEquals(EnvCheckStatus.HIT, houdini.status)
        assertEquals(EnvCheckStrength.STRONG, houdini.strength)

        val clean = EnvironmentAnalyzers.assessQemuProperties(
            mapOf("ro.boot.hardware" to "qcom", "ro.hardware.egl" to "angle")
        )
        assertEquals(EnvCheckStatus.CLEAR, clean.status)
    }

    @Test
    fun mediaCodecDetectsGoldfishAndSoftwareOnly() {
        val goldfish = EnvironmentAnalyzers.assessMediaCodecs(
            listOf("c2.goldfish.h264.decoder", "c2.android.aac.decoder")
        )
        assertEquals(EnvCheckStatus.HIT, goldfish.status)
        assertEquals(EnvCheckStrength.STRONG, goldfish.strength)

        val swOnly = EnvironmentAnalyzers.assessMediaCodecs(
            listOf("c2.android.avc.decoder", "OMX.google.aac.decoder")
        )
        assertEquals(EnvCheckStatus.HIT, swOnly.status)
        assertEquals(EnvCheckStrength.MEDIUM, swOnly.strength)

        val hw = EnvironmentAnalyzers.assessMediaCodecs(
            listOf("c2.qti.avc.decoder", "c2.android.aac.decoder")
        )
        assertEquals(EnvCheckStatus.CLEAR, hw.status)
    }

    @Test
    fun inputDevicesDetectVirtualInput() {
        val hit = EnvironmentAnalyzers.assessInputDevices(listOf("qwerty2", "virtio_input_multi_touch"))
        assertEquals(EnvCheckStatus.HIT, hit.status)

        val clean = EnvironmentAnalyzers.assessInputDevices(listOf("fts_ts", "gpio-keys"))
        assertEquals(EnvCheckStatus.CLEAR, clean.status)
    }

    @Test
    fun virtualAppContainerDetectsNestedPathAndLibraries() {
        val nested = EnvironmentAnalyzers.assessVirtualAppContainer(
            filesDirPath = "/data/user/0/com.lbe.parallel.intl/parallel_intl/0/com.dsh.secmonitor/files",
            packageName = "com.dsh.secmonitor",
            mapsText = null
        )
        assertEquals(EnvCheckStatus.HIT, nested.status)
        assertEquals(EnvCheckStrength.STRONG, nested.strength)

        val byMaps = EnvironmentAnalyzers.assessVirtualAppContainer(
            filesDirPath = "/data/user/0/com.dsh.secmonitor/files",
            packageName = "com.dsh.secmonitor",
            mapsText = "7a000000-7a100000 r-xp /data/app/libblackbox.so"
        )
        assertEquals(EnvCheckStatus.HIT, byMaps.status)

        val normal = EnvironmentAnalyzers.assessVirtualAppContainer(
            filesDirPath = "/data/user/0/com.dsh.secmonitor/files",
            packageName = "com.dsh.secmonitor",
            mapsText = "7a000000-7a100000 r-xp /system/lib64/libc.so"
        )
        assertEquals(EnvCheckStatus.CLEAR, normal.status)
    }

    @Test
    fun batteryProfileAvoidsFalsePositivesOnNormalChargingPhone() {
        val normalCharging = EnvironmentAnalyzers.assessBatteryProfile(
            present = true, temperatureTenthsC = 325, voltageMv = 4250,
            technology = "Li-ion", level = 100, scale = 100, plugged = 1
        )
        assertEquals(EnvCheckStatus.CLEAR, normalCharging.status)

        val fakeBattery = EnvironmentAnalyzers.assessBatteryProfile(
            present = false, temperatureTenthsC = 0, voltageMv = 0,
            technology = "", level = 100, scale = 100, plugged = 1
        )
        assertEquals(EnvCheckStatus.HIT, fakeBattery.status)
        assertEquals(EnvCheckStrength.MEDIUM, fakeBattery.strength)
    }

    @Test
    fun sensorDynamicsDetectsFrozenConstantSamples() {
        val frozen = List(6) { floatArrayOf(0f, 9.81f, 0f) }
        val hit = EnvironmentAnalyzers.assessSensorDynamics(
            accelSamples = frozen,
            gyroSamples = List(6) { floatArrayOf(0f, 0f, 0f) },
            hasAccelSensor = true,
            hasGyroSensor = true
        )
        assertEquals(EnvCheckStatus.HIT, hit.status)
        assertTrue(hit.enhancedOnly)

        val noisyAccel = listOf(
            floatArrayOf(0.01f, 9.80f, 0.02f),
            floatArrayOf(0.02f, 9.81f, 0.01f),
            floatArrayOf(0.00f, 9.79f, 0.03f),
            floatArrayOf(0.01f, 9.82f, 0.02f)
        )
        val noisyGyro = listOf(
            floatArrayOf(0.001f, -0.001f, 0.002f),
            floatArrayOf(0.002f, 0.000f, 0.001f),
            floatArrayOf(-0.001f, 0.001f, 0.000f),
            floatArrayOf(0.000f, -0.002f, 0.001f)
        )
        val clear = EnvironmentAnalyzers.assessSensorDynamics(
            accelSamples = noisyAccel,
            gyroSamples = noisyGyro,
            hasAccelSensor = true,
            hasGyroSensor = true
        )
        assertEquals(EnvCheckStatus.CLEAR, clear.status)
    }

    @Test
    fun enhancedChecksAreUnavailableWhenPermissionNotGranted() {
        val tel = EnvironmentAnalyzers.assessEnhancedTelephony(
            permissionGranted = false,
            line1Number = null, voiceMailNumber = null, simOperator = null,
            simOperatorName = null, networkOperatorName = null, deviceId = null,
            simSerial = null, activeModemCount = null
        )
        assertEquals(EnvCheckStatus.UNAVAILABLE, tel.status)

        val loc = EnvironmentAnalyzers.assessEnhancedLocationAndWifi(
            permissionGranted = false,
            wifiSsid = null, cellInfoCount = null, isMockLocation = null, lastLat = null, lastLon = null
        )
        assertEquals(EnvCheckStatus.UNAVAILABLE, loc.status)

        val bt = EnvironmentAnalyzers.assessEnhancedBluetooth(
            permissionGranted = false,
            hasAdapter = false, adapterName = null, bleSupported = false
        )
        assertEquals(EnvCheckStatus.UNAVAILABLE, bt.status)
    }

    @Test
    fun enhancedChecksDetectEmulatorTelephonyWifiAndBluetooth() {
        val telHit = EnvironmentAnalyzers.assessEnhancedTelephony(
            permissionGranted = true,
            line1Number = "15555215554", voiceMailNumber = "15552175049", simOperator = "310260",
            simOperatorName = "Android", networkOperatorName = "Android",
            deviceId = null, simSerial = null, activeModemCount = 1
        )
        assertEquals(EnvCheckStatus.HIT, telHit.status)
        assertEquals(EnvCheckStrength.STRONG, telHit.strength)

        val wifiHit = EnvironmentAnalyzers.assessEnhancedLocationAndWifi(
            permissionGranted = true,
            wifiSsid = "\"AndroidWifi\"", cellInfoCount = 0,
            isMockLocation = false, lastLat = 37.4219, lastLon = -122.0840
        )
        assertEquals(EnvCheckStatus.HIT, wifiHit.status)
        assertEquals(EnvCheckStrength.STRONG, wifiHit.strength)

        val btHit = EnvironmentAnalyzers.assessEnhancedBluetooth(
            permissionGranted = true,
            hasAdapter = false, adapterName = null, bleSupported = false
        )
        assertEquals(EnvCheckStatus.HIT, btHit.status)
    }

    @Test
    fun enhancedPermissionsAdaptByApiLevel() {
        val api30Reqs = EnhancedPermissions.applicableRequirements(30).map { it.permission }
        assertFalse(api30Reqs.contains(EnhancedPermissions.BLUETOOTH_CONNECT))
        assertTrue(api30Reqs.contains(EnhancedPermissions.READ_PHONE_STATE))

        val api34Reqs = EnhancedPermissions.applicableRequirements(34).map { it.permission }
        assertTrue(api34Reqs.contains(EnhancedPermissions.BLUETOOTH_CONNECT))

        val missing = EnhancedPermissions.missingRuntimePermissions(
            34,
            setOf(EnhancedPermissions.READ_PHONE_STATE)
        )
        assertFalse(missing.contains(EnhancedPermissions.READ_PHONE_STATE))
        assertTrue(missing.contains(EnhancedPermissions.ACCESS_FINE_LOCATION))
        assertTrue(missing.contains(EnhancedPermissions.ACCESS_COARSE_LOCATION))
        assertTrue(missing.contains(EnhancedPermissions.BLUETOOTH_CONNECT))
    }
}
