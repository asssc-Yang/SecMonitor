package com.dsh.secmonitor.monitor

import android.app.Activity
import android.app.Application
import android.os.Bundle
import com.dsh.secmonitor.state.MonitorRepository

/**
 * 通过 Application.ActivityLifecycleCallbacks 统一采集本应用的运行状态。
 *
 * 只使用应用自身的生命周期回调，因此：
 * - 不需要任何权限；
 * - 只能判断本应用是否在前台，不能判断其他应用的前台状态；
 * - 真正的窗口焦点状态由各 Activity 的 onWindowFocusChanged 上报（见 BaseMonitoredActivity）。
 */
class ForegroundMonitor : Application.ActivityLifecycleCallbacks {

    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {
        MonitorRepository.onActivityCreated(activity)
    }

    override fun onActivityStarted(activity: Activity) {
        MonitorRepository.onActivityStarted(activity)
    }

    override fun onActivityResumed(activity: Activity) {
        MonitorRepository.onActivityResumed(activity)
    }

    override fun onActivityPaused(activity: Activity) {
        MonitorRepository.onActivityPaused(activity)
    }

    override fun onActivityStopped(activity: Activity) {
        MonitorRepository.onActivityStopped(activity)
    }

    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit

    override fun onActivityDestroyed(activity: Activity) = Unit
}
