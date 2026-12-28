package com.dsh.secmonitor.monitor

import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.annotation.RequiresApi

/**
 * Android 14（API 34）及以上系统截图事件检测。
 *
 * 使用公开 API：
 * - 权限 android.permission.DETECT_SCREEN_CAPTURE（install-time 权限，无需运行时申请）；
 * - Activity.registerScreenCaptureCallback（在 onStart 注册）；
 * - Activity.unregisterScreenCaptureCallback（在 onStop 注销）。
 *
 * 官方能力边界：
 * - 只在用户通过特定硬件按键组合截图时回调；
 * - ADB、测试命令与仪器测试触发的截图不会回调；
 * - 回调不提供截图内容，只告知"发生了截图"；
 * - 开启 FLAG_SECURE 后不能假定每次截图尝试都一定触发回调。
 *
 * 低于 API 34 的设备不具备该能力，界面必须显示灰色"不支持"，
 * 本类在低版本上不会产生任何回调，也不会伪造回调结果。
 */
class ScreenCaptureMonitor(
    private val activity: Activity,
    private val onCaptured: () -> Unit
) {

    private var callbackRef: Any? = null

    var isRegistered: Boolean = false
        private set

    /** 当前系统是否支持官方截图事件检测 API。 */
    val isSupported: Boolean
        get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE

    /** 当前不可用/受限的原因，用于灰色状态说明。 */
    var statusNote: String = ""
        private set

    /** 在 onStart 中调用。返回是否注册成功。 */
    fun register(): Boolean {
        if (isRegistered) return true
        if (!isSupported) {
            statusNote = "当前系统为 Android " + Build.VERSION.RELEASE + "（API " + Build.VERSION.SDK_INT +
                "），不支持官方截图事件检测（需要 Android 14 / API 34 及以上）。"
            return false
        }
        if (activity.checkSelfPermission(PERMISSION) != PackageManager.PERMISSION_GRANTED) {
            statusNote = "系统未授予 " + PERMISSION + " 权限，截图事件检测不可用。"
            return false
        }
        return try {
            callbackRef = ScreenCaptureApi34.register(activity) { onCaptured() }
            isRegistered = true
            statusNote = "截图检测回调已注册（onStart 注册 / onStop 注销）。"
            true
        } catch (t: Throwable) {
            statusNote = "注册截图检测回调失败：" + t.javaClass.simpleName + "。"
            Log.w(TAG, "registerScreenCaptureCallback 失败", t)
            false
        }
    }

    /** 在 onStop 中调用。 */
    fun unregister() {
        val ref = callbackRef
        if (ref == null) {
            isRegistered = false
            return
        }
        if (isRegistered && isSupported) {
            try {
                ScreenCaptureApi34.unregister(activity, ref)
            } catch (t: Throwable) {
                Log.w(TAG, "unregisterScreenCaptureCallback 失败", t)
            }
        }
        callbackRef = null
        isRegistered = false
    }

    companion object {
        private const val TAG = "ScreenCaptureMonitor"
        const val PERMISSION = "android.permission.DETECT_SCREEN_CAPTURE"
    }
}

/**
 * 承载 API 34 专有类型，避免在低版本设备上加载不存在的类
 * （方法体只在 [ScreenCaptureMonitor.isSupported] 为 true 时执行）。
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
private object ScreenCaptureApi34 {

    fun register(activity: Activity, onCaptured: () -> Unit): Any {
        val callback = Activity.ScreenCaptureCallback { onCaptured() }
        activity.registerScreenCaptureCallback(activity.mainExecutor, callback)
        return callback
    }

    fun unregister(activity: Activity, callbackRef: Any) {
        val callback = callbackRef as? Activity.ScreenCaptureCallback ?: return
        activity.unregisterScreenCaptureCallback(callback)
    }
}
