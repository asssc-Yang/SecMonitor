package com.dsh.secmonitor

import android.app.Application
import com.dsh.secmonitor.monitor.ForegroundMonitor
import com.dsh.secmonitor.state.MonitorRepository

class MonitorApp : Application() {

    override fun onCreate() {
        super.onCreate()
        // 初始化状态仓库：加载本地历史记录与设置（不会申请任何权限、不会联网）
        MonitorRepository.init(this)
        registerActivityLifecycleCallbacks(ForegroundMonitor())
    }
}
