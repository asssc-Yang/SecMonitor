package com.dsh.secmonitor.monitor

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import com.dsh.secmonitor.core.AppIdentitySnapshot
import java.security.MessageDigest

/**
 * 读取本应用的真实安装数据（包名、版本、签名指纹、安装来源、UID 等）。
 *
 * 全部使用公开 API，不需要任何权限；读取过程涉及 PackageManager 查询，请在后台线程调用。
 */
class AppIdentityReader(private val context: Context) {

    fun read(): AppIdentitySnapshot {
        val pm = context.packageManager
        val packageName = context.packageName
        val info: PackageInfo? = try {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        } catch (t: Throwable) {
            Log.w(TAG, "读取包信息失败", t)
            try {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
            } catch (t2: Throwable) {
                null
            }
        }
        if (info == null) {
            return AppIdentitySnapshot(
                packageName = packageName,
                readable = false,
                note = "无法读取本应用的包信息。"
            )
        }

        val applicationInfo: ApplicationInfo? = try {
            pm.getApplicationInfo(packageName, 0)
        } catch (t: Throwable) {
            null
        }

        var signature = ""
        var hasHistory = false
        var multiple = false
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val signingInfo = info.signingInfo
                if (signingInfo != null) {
                    hasHistory = signingInfo.hasMultipleSigners().not() && signingInfo.hasPastSigningCertificates()
                    multiple = signingInfo.hasMultipleSigners()
                    val signers = signingInfo.apkContentsSigners
                    signature = signers?.firstOrNull()?.let { sha256(it.toByteArray()) } ?: ""
                }
            } else {
                @Suppress("DEPRECATION")
                val signers = info.signatures
                signature = signers?.firstOrNull()?.let { sha256(it.toByteArray()) } ?: ""
            }
        } catch (t: Throwable) {
            Log.d(TAG, "读取签名失败：" + t.javaClass.simpleName)
        }

        val installer = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName ?: "未提供（可能为系统安装或未记录）"
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName) ?: "未提供（可能为系统安装或未记录）"
            }
        } catch (t: Throwable) {
            "无法读取"
        }

        return AppIdentitySnapshot(
            packageName = packageName,
            versionName = info.versionName ?: "",
            versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else {
                @Suppress("DEPRECATION")
                info.versionCode.toLong()
            },
            firstInstallTime = info.firstInstallTime,
            lastUpdateTime = info.lastUpdateTime,
            uid = applicationInfo?.uid ?: -1,
            sourceDir = applicationInfo?.sourceDir ?: info.applicationInfo?.sourceDir ?: "",
            installer = installer,
            debuggable = applicationInfo != null && applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
            targetSdk = applicationInfo?.targetSdkVersion ?: info.applicationInfo?.targetSdkVersion ?: 0,
            signatureSha256 = signature,
            hasSigningHistory = hasHistory,
            hasMultipleSigners = multiple,
            readable = true,
            note = "以上均为本应用真实的安装数据，直接来自 PackageManager 与签名信息。"
        )
    }

    private fun sha256(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val builder = StringBuilder(digest.size * 2)
        digest.forEach { byte ->
            val value = byte.toInt() and 0xFF
            if (value < 0x10) builder.append('0')
            builder.append(Integer.toHexString(value).uppercase())
        }
        return builder.toString()
    }

    private companion object {
        const val TAG = "AppIdentityReader"
    }
}
