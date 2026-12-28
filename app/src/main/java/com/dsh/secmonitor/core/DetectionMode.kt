package com.dsh.secmonitor.core

/**
 * 增强检测模式配置。
 *
 * 设计原则：
 * - 默认 [enabled] = false：不申请任何运行时权限，不执行可能触发 Root 管理器弹窗的主动 su 探测；
 * - 用户在「设备完整性」页面主动开启增强模式后，才展示权限说明并由用户自行决定是否授权；
 * - 即使开启增强模式，主动 `su` 探测（[allowActiveSuProbe]）仍默认关闭，需用户再次显式勾选。
 */
data class EnhancedDetectionConfig(
    val enabled: Boolean = false,
    val allowActiveSuProbe: Boolean = false
)

/** 增强模式的一项可选运行时权限定义。 */
data class EnhancedPermissionRequirement(
    val permission: String,
    val label: String,
    val purpose: String,
    val minSdk: Int = 24,
    val maxSdk: Int = Int.MAX_VALUE
) {
    fun isApplicable(sdkInt: Int): Boolean = sdkInt in minSdk..maxSdk
}

/** 界面展示用的权限当前状态。 */
data class EnhancedPermissionStatus(
    val requirement: EnhancedPermissionRequirement,
    val granted: Boolean
)

/**
 * 增强模式使用的运行时权限清单（纯逻辑，便于单测）。
 *
 * 注意：这些权限全部为 Android 运行时危险权限，默认处于**未授予**状态；
 * 应用启动时不会主动弹出权限请求，只有用户主动开启增强模式并点击「申请权限」才会触发系统授权窗。
 */
object EnhancedPermissions {

    const val READ_PHONE_STATE = "android.permission.READ_PHONE_STATE"
    const val ACCESS_FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION"
    const val ACCESS_COARSE_LOCATION = "android.permission.ACCESS_COARSE_LOCATION"
    const val BLUETOOTH_CONNECT = "android.permission.BLUETOOTH_CONNECT"
    const val ACCESS_WIFI_STATE = "android.permission.ACCESS_WIFI_STATE"

    val REQUIREMENTS: List<EnhancedPermissionRequirement> = listOf(
        EnhancedPermissionRequirement(
            permission = READ_PHONE_STATE,
            label = "读取手机状态（READ_PHONE_STATE）",
            purpose = "用于检测模拟器默认电话号码（1555521xxxx）、语音信箱、SIM 状态、运营商及调制解调器特征（不保存、不上传任何号码）",
            minSdk = 24
        ),
        EnhancedPermissionRequirement(
            permission = ACCESS_FINE_LOCATION,
            label = "精确定位（ACCESS_FINE_LOCATION）",
            purpose = "用于检测蜂窝基站列表（allCellInfo）、虚拟 Wi-Fi SSID（AndroidWifi / VirtWifi）及模拟定位 / 默认坐标特征",
            minSdk = 24
        ),
        EnhancedPermissionRequirement(
            permission = BLUETOOTH_CONNECT,
            label = "附近设备 / 蓝牙（BLUETOOTH_CONNECT）",
            purpose = "Android 12+ 用于检查真实蓝牙硬件适配器是否存在及其名称特征",
            minSdk = 31
        )
    )

    /** 返回当前系统版本适用的运行时权限定义。 */
    fun applicableRequirements(sdkInt: Int): List<EnhancedPermissionRequirement> =
        REQUIREMENTS.filter { it.isApplicable(sdkInt) }

    /**
     * 计算需要向系统申请的权限数组（过滤掉已授予的权限）。
     * 当请求精确定位时，按 Android 12+ 规范一并附上 ACCESS_COARSE_LOCATION。
     */
    fun missingRuntimePermissions(sdkInt: Int, grantedPermissions: Set<String>): List<String> {
        val result = ArrayList<String>()
        applicableRequirements(sdkInt).forEach { req ->
            if (!grantedPermissions.contains(req.permission)) {
                result += req.permission
                if (req.permission == ACCESS_FINE_LOCATION && !grantedPermissions.contains(ACCESS_COARSE_LOCATION)) {
                    result += ACCESS_COARSE_LOCATION
                }
            }
        }
        return result.distinct()
    }
}
