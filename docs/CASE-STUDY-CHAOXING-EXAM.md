# 案例研究：学习通（超星）6.7.8 考试监考的「设备行为抓取」

> 分析对象：`C:\Users\27662\Downloads\学习通.apk`（251.0 MB）
> SHA-256：`BD020876A60D61DEFFD9819440FAF0890E3D7B544A4396559817B2142FA8CB14`
> package `com.chaoxing.mobile` · versionName 6.7.8（10946）· minSdk 21 · **targetSdk 30** · compileSdk 34
> 结构：18955 个 zip 条目；`classes.dex` 93.8 MB + `assets/RiskStub.dex` 639 KB；131 个 arm64 `.so`；964 个组件 / 69 个 service / 80 个权限

**分析方法**：只读取证。用 `zipfile` 直接读 DEX 字节做字符串/符号提取，用 `aapt2 dump xmltree` 解析二进制清单；未安装、未运行该应用，未修改任何文件，也未联网提交数据。**未做反编译到 Java 的还原**，因此下文只给出「类名 / 字符串 / API 符号」级别的证据与相应推断，标注为「推断」的部分不当作事实。

> ⚠️ **重要更正（第二轮复核后）**：`classes.dex` 的 DEX 头只有 **17 个类定义 / 351 条字符串 / 211 个方法**——它其实是**梆梆企业加固后的壳**（`com.secneo.apkwrapper`、`libDexHelper.so`），真正的业务代码以加密载荷形式内嵌在这个 93.8 MB 文件里。
> 因此下文所有「在 classes.dex 中命中」的类名与字符串，准确含义是「**壳内载荷的明文中可见**」——它们仍是可靠证据（明文片段 + 出现频次），但不能据此声称已还原应用的活类图。
> 相对地，`assets/RiskStub.dex` 是**未加壳的明文 DEX**（936 个类、6025 条字符串），可读性远高于壳内载荷；本报告中最强的检测项证据多来自它。

---

## 1. 总体架构：三层

| 层 | 位置 | 职责 | 证据 |
| --- | --- | --- | --- |
| 业务层 | `com.chaoxing.mobile.exam.*`（122 个类） | 考试流程、人脸采集、语音监考、答题约束 | `collect/FaceCollectManager`、`face/task/ExamFaceCaptureTask$LifecycleCaptureHandler`、`upload/ScreenMonitorUploadDispatcher$UploadQueue`、`bean/{LiveControlConfig,VoiceInvigilateInfo}` |
| 设备层 | `com.chaoxing.monitor.*`（30 个类） | 设备与应用信息采集、用户事件上报、常驻监测服务 | `bean/{APPInfo,DeviceInfo,UserEvent,UserEventExt,MonitorUserEventData}`、`service/MonitorService`、`api/{a,b}` |
| 三方风控 | `assets/RiskStub.dex`（936 类，491 个在 `com/coralline/sea`） | 设备指纹与环境风险（可被服务端动态开关） | 加载侧 `com.bangcle.everisk.core.RiskStubAPI` → **梆梆安全 Everisk**；字符串 `checker` / `suspendChecker` / `on_demand_switch` / `environmentInfo` / `hasNoSystemAlertWindow` / `certMd5` |

另外有两处容易被忽略的支撑件：
- `assets/meta-data/{manifest.mf, rsa.pub, rsa.sig}` —— 对自身 assets 做**签名校验**，防止投放包被二次打包篡改（这是风控 SDK 常见的自保护）。
- `assets/ChaoxingMonitor.html` + 字符串 `未注入JavascriptInterface：H5命中状态=` —— **H5 监考页通过 JSBridge 回传命中状态**。

---

## 2. 权限清单解读（80 条，按用途归并）

| 用途 | 代表权限 | 说明 |
| --- | --- | --- |
| 截屏 / 录屏 | `FOREGROUND_SERVICE_MEDIA_PROJECTION`、`FOREGROUND_SERVICE`、`DETECT_SCREEN_RECORDING` | 前者是跑 MediaProjection 前台服务的必需项；`DETECT_SCREEN_RECORDING` 在 AOSP 里是 **signature\|privileged**，普通应用声明了也拿不到（见 §4.1） |
| 浮窗 | `SYSTEM_ALERT_WINDOW`、`SYSTEM_OVERLAY_WINDOW` | 语音监考/悬浮球/推流控件 |
| 音视频 | `CAMERA`、`RECORD_AUDIO`、`CAPTURE_AUDIO_OUTPUT`(特权) | 人脸采集 + 课堂语音 |
| 定位 | `ACCESS_FINE_LOCATION`、`ACCESS_COARSE_LOCATION` | 考场定位类功能 |
| 设备状态 | `READ_PHONE_STATE`、`BLUETOOTH_*`、`NFC`、`ACCESS_WIFI_STATE` | 设备指纹/近场 |
| 系统级（普通应用无效） | `READ_LOGS`、`MOUNT_UNMOUNT_FILESYSTEMS`、`REPLACE_EXISTING_PACKAGE`、`KILL_BACKGROUND_PROCESSES`、`REORDER_TASKS` | 多数声明了也不会被授予，属"写上不亏"的兜底 |
| 渠道运营 | `REQUEST_INSTALL_PACKAGES`、`REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`、各家推送/badge 权限 | 与监考无关 |

**值得注意的工程决策：targetSdk = 30（而非更高）**。这意味着：
- 早期 Android 12+ 关于「不可信覆盖层触摸拦截」的默认防护**不适用**（该防护只对 targetSdk ≥ 31 生效）；
- 分区存储（scoped storage）强制不生效；
- 但代价是 Android 13/14 的部分新行为（通知权限、前台服务类型细化）需要额外适配。

---

## 3. 组件拓扑（与抓取相关的 service）

| 组件 | foregroundServiceType | 作用（推断） |
| --- | --- | --- |
| `com.chaoxing.monitor.service.MonitorService` | — | 监考监测主服务，配合 `UserEvent` 事件流 |
| `com.chaoxing.mobile.course.screenRecorder.ScreenRecordService` | **0x20 = MEDIA_PROJECTION** | MediaProjection 录屏 |
| `org.easydarwin.easyscreenlive.screen_live.CapScreenService` | **0x20 = MEDIA_PROJECTION** | 集成 **EasyDarwin EasyScreenLive**，把屏幕推成 RTSP 流 |
| `com.chaoxing.study.screencast.websocket.ScreenCastService` | — | WebSocket 屏幕共享 |
| `com.chaoxing.facedetection.{compat,rw,sensetime}.activity.*` | — | 人脸采集/上传，商汤（SenseTime）链路 |

---

## 4. 逐项检测手段

### 4.1 截屏 / 录屏 / 屏幕共享
API 符号频次（`classes.dex`）：`MediaProjectionManager`×5、`createScreenCaptureIntent`×3、`getMediaProjection`×2、`VirtualDisplay`×7、`FLAG_SECURE`×1。

- **主动抓屏链路**：`ScreenRecordService(foregroundServiceType=MEDIA_PROJECTION)` + `VirtualDisplay` + `ImageReader` → 周期性截帧。用户可见字符串：`考试截屏服务`、`截屏服务正在后台运行`、`用于考试截屏的通知`、`状态 = 关闭屏幕共享`、`版本过低,无法截屏`。
- **证据上传**：`com.chaoxing.mobile.exam.upload.ScreenMonitorUploadDispatcher$UploadQueue` —— 抓到的帧进**上传队列**（截图作为违规证据）。
- `DETECT_SCREEN_RECORDING` 属特权权限，**普通应用即使声明也无效**；他们真正的检测靠自有的 MediaProjection 状态与风控 SDK。这一点对我们是重要提醒：*别指望声明一个拿不到的权限*。

### 4.2 前台 / 后台 / 焦点 / 切屏
- `ActivityLifecycleCallbacks`×26、`onWindowFocusChanged`×5、`onTrimMemory`×3、`getRunningAppProcesses`×5、`getRunningTasks`×6、`UsageStatsManager`×2。
- 事件模型：`bean/{UserEvent, UserEventExt, MonitorUserEventData}` + `monitor/api/{a,b}` → **切屏/离屏被当作"事件"逐条上报**，而不是只在本地判断。
- 风控 SDK 侧另有 `The app has entered the background.` / `The app has entered the foreground.` / `hasReceivedOnActivityPaused` / `isBackground` 等状态位，形成**双通道互相印证**。
- `UsageStatsManager` 需 `PACKAGE_USAGE_STATS`（特殊权限，清单里**没有**），所以那 2 处引用大概率是降级或第三方库残留（推断）。

### 4.3 悬浮窗
`SYSTEM_ALERT_WINDOW` 与字符串 `handleExamVoiceCall` 同段出现，说明**语音监考以悬浮窗形式呈现**；另有 `悬浮窗权限：可用于直播、课堂活动、超星课堂、录屏`、`获取悬浮窗权限, 打开AppSecActivity失败`。
风控 SDK 侧有 `hasNoSystemAlertWindow` —— 它把「**你自己有没有开悬浮窗**」也纳入环境评估（因为这会影响它自己的浮窗展示）。

### 4.4 多窗口 / 分屏 / 画中画
`isInMultiWindowMode`×1、`PictureInPicture`×17（含 `PictureInPictureParams`、`isInPictureInPictureMode`、`OnPictureInPictureModeChangedProvider`）。配合 §4.2 的焦点事件，可判断"是不是把考试界面缩到分屏/PiP 里去看答案"。

### 4.5 无障碍服务
`AccessibilityManager`×15、`getEnabledAccessibilityServiceList`×2 —— **读取当前已启用的无障碍服务列表**。这是"辅助答题外挂/读屏脚本"最直接的信号，且**普通应用即可读取，不需要任何权限**。

### 4.6 Root / Xposed / Frida / 调试 / 模拟器
- 字符串：`isRooted`、`/system/bin/su`×4、`xposed`×32、`frida`×8、`Emulator`×27、`goldfish`×3、`qemu`×10
- 用户可见的强提示：**`你的手机已经获得ROOT权限，存在安全风险！`**
- 与我们的 RootBeer 方案高度同源（su 路径、测试键、Xposed 类名、Frida 端口）。

### 4.7 代理 / VPN / 抓包
`http.proxy`、`getProxy`、`isWifiProxy`、`VPN`×9 —— 标准做法：读系统代理属性 + VPN 网络接口。

### 4.8 人脸与活体
- 自研/集成：`com.chaoxing.facedetection.*`（`FaceCollector`、`CollectConfig`、`sensetime.bean.SenseCaptureResult`）
- 考试侧：`com.chaoxing.mobile.exam.face.ExamFaceImageCapture` + `face/task/ExamFaceCaptureTask$LifecycleCaptureHandler`
  → **把"抓人脸帧"挂在生命周期回调上**（离开页面等时机自动抓一张）
- 活体指令文案：`请保持人脸在检测框内`、`请保持检测框内只有一个人脸`、`请上下点头`、`请保持不动`、`人脸被遮挡`、`人脸向右偏/向左偏/顺时针旋转/逆时针旋转`
- 服务端接口：`idaas-ans/app/v1/liveness/create-session`、`.../session-result`
- 另有原生库：`libCrwDLiveDetect.so`、`libCrwFastFaceDetect.so`、`libCameraYuvUtil.so`

### 4.9 设备指纹（梆梆安全 Everisk）
- `assets/RiskStub.dex` 936 个类，491 个在混淆包 `com/coralline/sea`（类名如 `LHvpNaCIbcOA`）；
- 加载侧证据：`classes.dex` 里出现 `Lcom/bangcle/everisk/core/RiskStubAPI`、`StepInfoType$LogTypeEnum`；
- 能力字符串：`checker`、`suspendChecker`、`on_demand_switch_and_filter_disabled`、`environmentInfo`、`certMd5`、`deviceId`、`appList`、`sensor`、`xposed`、`frida`、`hasNoSystemAlertWindow`；
- 结论：**服务端可远程开关/过滤**（`on_demand_switch` + `filter`），并按 `checkerName` 逐项启用。

---

## 4.10 第二轮交叉取证补充（外部 Agent 复核 + 本项目独立验证）

第二轮用两个独立只读任务交叉验证（agy / codebuddy，thinking effort = medium），并用 DEX 头解析与关键词计数复核，结论如下（全部已由本项目脚本二次验证）：

| 补充发现 | 证据（已复核） | 对本项目的意义 |
| --- | --- | --- |
| **应用被加固** | `classes.dex` 头：classes=17 / strings=351 / methods=211；含 `com/secneo`、`apkwrapper`、`DexHelper` | 说明"读 DEX 字符串"这类静态取证在加固应用上只能拿到载荷明文，**不能当作完整枚举** |
| **Android 15 录制回调** | `addScreenRecordingCallback` 在 RiskStub 侧命中 3 次（classes.dex 为 0） | 与我们 v1.1.0 用同一套公开 API，印证做法正确 |
| **虚拟显示归属探测** | RiskStub 含 `mOwnerPackageName`、`uniqueId`（反射读 `Display.mDisplayInfo`） | 他们试图**指认是哪个应用在投屏**；我们用公开的 `DisplayManager` 只能列设备，无法指认（我们文档里已如实说明） |
| **反调试（硬事实）** | `/proc/self/status`（3 次）、`TracerPid`（2 次） | ✅ **已采纳**为我们的 Root 检测运行时项（零权限） |
| **无障碍双源交叉** | RiskStub 含 `enabled_accessibility_services`（Settings.Secure） | ✅ **已采纳**为交叉核验（与 `getEnabledAccessibilityServiceList` 对照） |
| **远控软件专项** | RiskStub 含 `ToDesk`、`RustDesk` | ❌ 不采纳（需包名可见性/应用列表，隐私敏感） |
| **录音占用** | RiskStub 含 `getActiveRecordingConfigurations`（API 29+，公开 API） | 记录为可选扩展项（见 §7 备注），本轮未实现 |
| **虚拟定位** | `isFromMockProvider`（classes/RiskStub 各命中） | 记录为可选扩展项 |
| **无线调试** | `adb_enabled`、`service.adb.tcp.port` | 我们已有 ADB 状态项，可再加无线调试端口探测 |
| **防分屏的 UI 策略** | `WebAppNoSplitActivity`、`resizeableActivity`、`getCurrentWindowMetrics`/`getRealMetrics` | 他们**直接禁掉分屏**；我们选择"检测并提示"，不限制用户窗口模式 |
| **虚拟摄像头防注入** | RiskStub 含 `virtual_camera`、`face_check` | ❌ 不采纳（我们不采集人脸） |

第二轮复核同时也验证了我们原有判断：`DETECT_SCREEN_RECORDING` 属特权权限（普通应用无效）、`SYSTEM_ALERT_WINDOW` 用于语音监考浮窗、`getRunningTasks`/`UsageStatsManager` 对第三方基本失效。

---

## 5. 由此提炼的方法论（5 条可直接复用的经验）

1. **策略下发 + 能力探测再降级**：`LiveControlConfig/LiveControlParams` 由服务端决定"这场考试要开哪些检测"，`版本过低,无法截屏` 之类的分支则是**先探测能力、探测不到就降级**，而不是硬失败。
2. **事件化 + 可举证**：不在本地给结论，而是 `UserEvent` 事件流 + 截图证据 + 上传队列，服务端做最终判定——**避免"应用自己下结论"的争议**。
3. **多源交叉**：自有 monitor + 权威设备指纹 SDK + H5 桥三路并进，任一通道失效仍有旁证。
4. **采集点挂在生命周期上**：`ExamFaceCaptureTask$LifecycleCaptureHandler` 说明"在进入/离开页面的瞬间抓一帧"比定时轮询更省电也更有效。
5. **自保护**：assets 签名校验 + 风控 SDK 动态加载（`assets/RiskStub.dex` 不直接编入 `classes.dex`），提高二次打包门槛。

---

## 6. 对我们项目的取舍

| 学习通的做法 | 我们是否采纳 | 理由 |
| --- | --- | --- |
| 无障碍服务列表检测（`getEnabledAccessibilityServiceList`） | ✅ **采纳** | 公开 API、零权限，且对"读屏/自动化外挂"是强信号 |
| 多窗口 / 画中画状态（`isInMultiWindowMode`、`isInPictureInPictureMode`） | ✅ **采纳** | 公开 API、零权限，属于"窗口状态"检测的自然延伸 |
| 切屏 / 离屏事件统计（`UserEvent` 思路） | ✅ **采纳（只本地统计）** | 我们已有生命周期回调，聚合为会话级统计即可；**只存本地、不上传** |
| 服务端策略下发、能力探测后降级 | ✅ 已在用（`CapabilityDetector`） | 我们的能力表就是同一思路的本地版 |
| MediaProjection 主动截屏/录屏 + 前台服务 | ❌ 不采纳 | 需要用户每次授权 + 前台服务 + 大量权限；且我们是**被监测方**，不采集证据 |
| 悬浮窗（语音监考/推流控件） | ❌ 不采纳 | 项目硬约束：不申请 `SYSTEM_ALERT_WINDOW` |
| 设备指纹 SDK、读取已安装应用列表 | ❌ 不采纳 | 隐私敏感，且需要 `QUERY_ALL_PACKAGES` 或第三方 SDK；与"本地自监测"定位冲突 |
| 人脸 / 活体采集 | ❌ 不采纳 | 需要相机与生物识别，与项目定位无关 |
| `getRunningTasks` / `UsageStatsManager` | ❌ 不采纳 | Android 5+ 起对第三方基本失效；UsageStats 需 `PACKAGE_USAGE_STATS` 特殊权限 |
| `DETECT_SCREEN_RECORDING` 声明 | ❌ 不采纳 | AOSP 特权权限，普通应用声明无效；我们改用 Android 15 的公开回调 `addScreenRecordingCallback` |
| assets 签名自校验、DEX 动态加载 | ❌ 不采纳 | 属"自我保护"而非检测能力；我们开源交付、不追求加壳 |

---

## 7. 本次落地到本项目的实现

| 新增能力 | 实现 | 权限 | 位置 |
| --- | --- | --- | --- |
| 无障碍服务检测 | `AccessibilityManager.getEnabledAccessibilityServiceList(FEEDBACK_ALL_MASK)` + `AccessibilityServiceInfo` 名称/包名 | 无 | `monitor/DeviceBehaviorMonitor.kt` |
| 多窗口 / 画中画 | `Activity.isInMultiWindowMode`、`isInPictureInPictureMode`、`onMultiWindowModeChanged`、`onPictureInPictureModeChanged` | 无 | `ui/BaseMonitoredActivity.kt` |
| 会话切屏统计 | 复用前台/后台与焦点回调，统计「离屏次数 / 累计离屏时长 / 最近一次离屏与返回时间」 | 无 | `state/MonitorRepository.kt` + `core/DeviceBehavior.kt` |
| 反调试（第二轮采纳） | 读 `/proc/self/status` 的 `TracerPid`，非 0 即被 ptrace 跟踪 | 无 | `monitor/RootDetector.kt` |
| 无障碍双源交叉核验 | `Settings.Secure.enabled_accessibility_services` 与 `AccessibilityManager` 列表比对，不一致时在证据里说明 | 无 | `monitor/DeviceBehaviorMonitor.kt` |

以上都在「设备完整性」页与主页状态行呈现，**只存本地、不上传、不申请任何新权限**（APK 权限清单仍是 `DETECT_SCREEN_CAPTURE` 一条，已核验）。

### 7.1 复刻清单（v1.7.0）：对方每一项 → 我们的等价实现

按 `assets/RiskStub.dex` 里抽出的方法名逐项对标，全部零权限、只本地：

| 对方方法（梆梆 Everisk） | 我们的实现 | 位置 | 能力差异（如实标注） |
| --- | --- | --- | --- |
| `checkRootStatus` / `checkForRoot` / `isRoot` | RootBeer 逐项 + 本项目补充 | `monitor/RootDetector.kt` | 同等 |
| `checkSuExists` / `checkBinpathRoot` | su 路径扫描 15 条 + RootBeer | 同上 | 同等 |
| `checkMagisk` / `checkMagiskDeltaRiskStatus` | Magisk 二进制 + 痕迹路径（含 `/cache/.disable_magisk`、`/cache/magisk.log`、`/dev/.magisk.unblock`、`/init.magisk.rc`、`/dev/.lsposed`） | 同上 | 覆盖 Delta/Magisk 分支痕迹 |
| （Xposed/LSPosed/Substrate 类名） | `/proc/self/maps` 扫描 + RootBeer 应用检测 | 同上 + `EnvironmentDetector` | 弱化：只看模块名 |
| Frida 扫描 | `FRIDA` 检查：6 条落地路径 + maps 命中 `frida`/`gum-js-loop`/`gadget` | `monitor/RootDetector.kt` | 弱化：无端口扫描与 native 校验 |
| `checkInlineHook` / `checkRiskFrameStatus` | **弱化版**：`HookScanner` 扫描 `/proc/self/maps` 的 15 个 token | `core/EnvironmentSignals.kt` | **做不到**真正的函数入口校验（需 native 层） |
| `checkEmulatorStatus` | 六项（Build/路径/proc/传感器/硬件/ABI） | `monitor/EnvironmentDetector.kt` | 同等 |
| `checkWindowsEmulatorStatus` | `WindowsEnvClassifier`（WSA 关键词 + 纯 x86 ABI） | `core/EnvironmentSignals.kt` | 同等（我们已在 WSA 上可自测） |
| `checkVirtualEnvStatus` | `VirtualEnvClassifier`（dataDir 片段 + maps + 8 个已知包名） | 同上 | 弱化：看不到容器本身 |
| `checkMultiOpenStatus` | `MultiOpenClassifier`（dataDir 片段 + 已知多开包名） | 同上 | 弱化：改名即躲过 |
| `checkHttpProxyStatus` / `checkVpnProxyStatus` | `VpnProxyClassifier`（`http.proxyHost` + 网卡名 tun/tap/ppp/wg） | 同上 | 同等（不联网） |
| `checkActiveAudioRecording` / `checkMicrophone` | `AudioManager.getActiveRecordingConfigurations()` | `monitor/ExtendedEnvironmentProbe.kt` | **多数 Android 10+ 返回空**，已如实标注 |
| `checkAccessibilityStatus` / `checkAccessibilityAppsStatus` | 无障碍列表 + `Settings.Secure` 双源交叉 | `monitor/DeviceBehaviorMonitor.kt` | 同等（看不到"在做什么"） |
| `checkScreenSharingStatus` | Android 15 录制回调 + DisplayManager | `monitor/ScreenRecordingMonitor.kt` | 同等 |
| `checkSignature` / `checkServerCertificate*` | 只展示自身签名 SHA-256 指纹 | `monitor/AppIdentityReader.kt` | **不做**证书固定与防重打包判定 |
| `checkInstalledPackageName` | 仅限 Manifest `<queries>` 中声明的包名 | `AndroidManifest.xml` | **不做**全量应用枚举（无 QUERY_ALL_PACKAGES） |
| `adb_enabled` / 无线调试 | `Settings.Global.ADB_ENABLED` | `monitor/RootDetector.kt` | 无线调试端口未做（记录为扩展项） |
| Bootloader 解锁 / 验证启动 | ✅ 我们独有 | `monitor/BootloaderProbe.kt` | 对方两份 DEX 中未发现该检查 |

**明确做不到的三项**（不是遗漏，是能力边界）：native 层 Inline Hook 字节校验、证书固定/防重打包判定、全量已安装应用枚举。

**可选扩展项**（本轮未做，仅记录）：`AudioManager.getActiveRecordingConfigurations()`（API 29+，公开 API，可探测是否有应用正在录音）、`Location.isFromMockProvider()`（虚拟定位）、无线调试端口 `service.adb.tcp.port`。

---

## 8. 合规与伦理边界（本项目立场）

学习通做这些是为了**教学考试的公平性**，属于其业务正当性范围内的风控；本项目的目标不同——它是**面向用户自己的本地监测面板**，只回答"我自己的设备/环境现在是什么状态"。

因此我们刻意不做：主动截屏取证、读取他人应用列表、上传任何数据、申请监控类权限。
本案例研究的产出**只用于改进本项目自身的检测能力与文档说明**，不包含任何绕过学习通检测的方法，也不提供其代码片段。
