package com.dsh.secmonitor.monitor

import android.app.Activity
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.util.concurrent.Executor

/**
 * 屏幕录制 / 共享状态检测（屏幕共享的第二类线索，也是最准确的线索）。
 *
 * 使用 Android 15（API 35）新增的**公开 API**：
 * `WindowManager.addScreenRecordingCallback(Executor, Consumer<Integer>)` /
 * `WindowManager.removeScreenRecordingCallback(Consumer<Integer>)`，
 * 回调值对应 `WindowManager.SCREEN_RECORDING_STATE_VISIBLE(1)` /
 * `SCREEN_RECORDING_STATE_NOT_VISIBLE(0)`。
 *
 * 为什么用反射：本项目的 compileSdk 为 34（Android 14），该 API 自 API 35 才进入 SDK。
 * 反射调用的仍然是**公开 API**（不是 @hide 私有接口），并且只在 API 35 及以上执行；
 * 低版本设备上本类不会注册任何回调，也不会伪造任何结果，界面显示为灰色「不支持」。
 *
 * 能力边界：
 * - 只在 API 35 及以上可用；
 * - 该状态表示「本应用所在屏幕正在被录制/共享」，但系统不提供是哪个应用在录制；
 * - 未上报 = 没有证据，不等于绝对没有被共享（例如外部相机拍摄屏幕无法被检测）。
 */
class ScreenRecordingMonitor(private val activity: Activity) {

    private var consumer: Any? = null
    private var addMethod: Method? = null
    private var removeMethod: Method? = null
    private var resolved = false

    var statusNote: String = ""
        private set

    /** 当前系统是否支持该 API。 */
    val isSupported: Boolean
        get() = Build.VERSION.SDK_INT >= ANDROID_15 && resolveMethods() != null

    /** 注册回调，返回是否注册成功。 */
    fun register(onStateChanged: (Int) -> Unit): Boolean {
        if (consumer != null) return true
        if (Build.VERSION.SDK_INT < ANDROID_15) {
            statusNote = "当前系统为 Android " + Build.VERSION.RELEASE + "（API " + Build.VERSION.SDK_INT +
                "），不支持录制状态回调（需要 Android 15 / API 35 及以上）。"
            return false
        }
        val method = resolveMethods()
        if (method == null) {
            statusNote = "系统未提供 addScreenRecordingCallback 方法，无法检测录制状态。"
            return false
        }
        return try {
            val callbackType = method.parameterTypes[1]
            if (!callbackType.isInterface) {
                statusNote = "录制状态回调类型不是接口，无法安全注册。"
                return false
            }
            val executor = Executor { command -> Handler(Looper.getMainLooper()).post(command) }
            val proxy = Proxy.newProxyInstance(callbackType.classLoader, arrayOf(callbackType)) { _, invoked, args ->
                if (invoked != null && invoked.name == "accept" && args != null && args.isNotEmpty()) {
                    val value = args[0]
                    if (value is Int) {
                        onStateChanged(value)
                    }
                }
                null
            }
            method.invoke(activity.windowManager, executor, proxy)
            consumer = proxy
            statusNote = "已注册系统录制状态回调（Android 15+ 官方 API）。"
            true
        } catch (t: Throwable) {
            statusNote = "注册录制状态回调失败：" + t.javaClass.simpleName + "。"
            Log.w(TAG, "addScreenRecordingCallback 调用失败", t)
            consumer = null
            false
        }
    }

    fun unregister() {
        val proxy = consumer ?: return
        try {
            removeMethod?.invoke(activity.windowManager, proxy)
        } catch (t: Throwable) {
            Log.w(TAG, "removeScreenRecordingCallback 调用失败", t)
        }
        consumer = null
    }

    private fun resolveMethods(): Method? {
        if (!resolved) {
            resolved = true
            try {
                val windowManagerClass = Class.forName("android.view.WindowManager")
                addMethod = windowManagerClass.methods.firstOrNull {
                    it.name == "addScreenRecordingCallback" && it.parameterTypes.size == 2
                }
                removeMethod = windowManagerClass.methods.firstOrNull {
                    it.name == "removeScreenRecordingCallback" && it.parameterTypes.size == 1
                }
            } catch (t: Throwable) {
                addMethod = null
                removeMethod = null
            }
        }
        return addMethod
    }

    companion object {
        private const val TAG = "ScreenRecordingMonitor"
        private const val ANDROID_15 = 35
    }
}
