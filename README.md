# SecMonitor · Android 应用安全监测与风险可视化工具

> **v1.8.0**（versionCode 9）· 包名 `com.dsh.secmonitor` · minSdk **24**（Android 7.0）· target/compileSdk **34**（Android 14）

一个**完全本地运行**的原生 Android（Kotlin）安全自测面板：检查**你自己的设备**是否被 Root / Hook、
是否跑在虚拟机 / 模拟器里、屏幕是否正在被录屏或投屏、窗口焦点与触摸是否异常、输入法 / 剪贴板 / 输入来源有什么变化，
并用**颜色 + 文字标签 + 图标**三态（正常 / 注意 / 未知）把结果如实展示给你。

**它不是杀毒软件，也不是"反监控"工具，更不是游戏外挂。**
它不联网、不上传、不截屏取证、不读取别人的数据，只读自己设备上的公开系统信号，并严格区分
「**查到了**」「**没查到**」「**根本查不了**」——查不到的状态一律显示为**灰色「未知」**，绝不会伪装成绿色「安全」。

> 📘 每一项检测的取样路径、阈值、以及「它测不到什么」→ 见 **[METHODS.md](METHODS.md)**
> 🧪 测试与验证记录 → **[TEST_REPORT.md](TEST_REPORT.md)**
> 🔬 真实案例研究（学习通考试监考 APK 的取证分析）→ **[docs/CASE-STUDY-CHAOXING-EXAM.md](docs/CASE-STUDY-CHAOXING-EXAM.md)**

---

## 一、这个软件是干什么的

**目标用户**：想搞清楚"我这台手机当前处于什么状态"的普通用户 / 开发者 / 安全测试者。

它回答四类问题：

| 问题 | 对应检测 |
| --- | --- |
| 我的应用窗口 / 输入是否安全？ | 前台状态、窗口焦点、触摸遮挡（点击劫持）、截图防护、系统截图事件、屏幕录制、投屏/共享屏幕、输入法、剪贴板、输入来源、多窗口/画中画、无障碍服务、会话离屏统计 |
| 我的手机是否被 Root / Hook？ | 36 项 Root / Hook / 系统完整性检查（见下） |
| 我是不是跑在模拟器或虚拟机里？ | 标准 17 项 + 增强 4 项虚拟化环境检查 |
| 这个 App 的身份是否被改过？ | 应用签名指纹、安装来源、应用身份轮换（构建期改包名/签名） |

**明确不做的事**：联网、上传数据、收集可识别信息、主动截屏取证、读取已安装应用全量列表（无 QUERY_ALL_PACKAGES）、
申请悬浮窗 / 无障碍服务 / 存储 / 使用统计等敏感权限。

---

## 二、能检测什么

### 2.1 窗口与输入（标准模式，零运行时权限）

| 检测项 | 怎么测 | 分级 |
| --- | --- | --- |
| 自身前台状态 | `ActivityLifecycleCallbacks`（前台可见 / 后台） | 绿 / 灰 |
| 窗口焦点 | `onWindowFocusChanged` | 黄「窗口焦点已变化」 |
| 触摸遮挡（点击劫持） | `MotionEvent.getFlags()`：`FLAG_WINDOW_IS_OBSCURED` 与 `FLAG_WINDOW_IS_PARTIALLY_OBSCURED`（API 29+）；完全遮挡默认拦截，敏感控件另设 `setFilterTouchesWhenObscured(true)` | 红 / 黄 / 灰 |
| 截图防护 | `FLAG_SECURE` 开关（持久化，页面切换自动重应用） | 蓝「防护中」 |
| 系统截图事件（Android 14+） | `Activity.registerScreenCaptureCallback` + `DETECT_SCREEN_CAPTURE` | 红事件 |
| 屏幕录制状态（Android 15+） | 反射调用 `WindowManager.addScreenRecordingCallback` | 黄 / 绿 / 灰 |
| 屏幕共享 / 投屏 | `DisplayManager` 显示列表 + `DisplayListener` | 黄 |
| 输入法（IME） | `Settings.Secure` 默认输入法 + `InputMethodManager` + `WindowInsetsCompat` 判断软键盘可见性 | 绿 / 黄 |
| 剪贴板变化 | 前台监听 `ClipboardManager.OnPrimaryClipChangedListener`，**只读元数据**（MIME / 描述），不读剪贴板内容 | 黄 |
| 输入来源（键入 / 粘贴） | `InputConnectionWrapper` + `TextView.onTextContextMenuItem` 区分手动输入 vs 粘贴 / 拖拽 | 灰 / 黄 |
| 多窗口 / 画中画 | `isInMultiWindowMode` / `isInPictureInPictureMode` + 回调 | 黄（中性事实） |
| 无障碍服务 | `AccessibilityManager.getEnabledAccessibilityServiceList` + `Settings.Secure.enabled_accessibility_services` 双源交叉核验 | 黄（列出服务） |
| 会话离屏统计 | 复用生命周期回调，统计离屏次数 / 累计时长 / 最近离开与返回时间 | 灰（中性统计，只存本地） |

### 2.2 Root / Hook / 系统完整性（36 项检查，标准模式零权限）

| 类别 | 具体手段 |
| --- | --- |
| **硬件密钥证明** | AndroidKeyStore 临时 EC 密钥 + 随机 challenge，解析 `KeyDescription` 的 `RootOfTrust`（`deviceLocked` / `verifiedBootState` / `attestationSecurityLevel`），读完即删 |
| **Bootloader** | `/proc/cmdline`、`/proc/bootconfig`（`verifiedBootState` / `flash.locked` / `secureboot` 等） |
| **内核版本** | `/proc/version` + `Os.uname()`：KernelSU / KSU / SukiSU / WildKSU / ksunext / APatch / Magisk / `-dirty` / `runner@` CI 特征 |
| **SELinux** | `/sys/fs/selinux/enforce` + `getenforce` → Enforcing / Permissive / Disabled / 无法检查 |
| **系统属性深度核查** | 一次性批量 `getprop`：`ro.debuggable`、`ro.secure`、`service.adb.root`、`ro.build.type/tags`、`ro.boot.vbmeta.device_state`、`ro.boot.veritymode`、`warranty_bit` 及 magisk/kernelsu/lsposed/zygisk/susfs/apatch 属性 |
| **代码段脏页（Inline Hook）** | `/proc/self/smaps`：`libart.so`、`libc.so`、`libandroid_runtime.so`、`libbinder.so` 的 `r-xp` 段 `Private_Dirty` / `Shared_Dirty` → Zygisk/Riru/LSPosed 的 COW 脏页、Frida/Dobby/LSPlant 的 inline hook |
| **内存映射注入** | `/proc/self/maps`：frida、linjector、xposed、lsposed、lsplant、lspd、edxposed、riru、zygisk、rezygisk、magisk、shamiko、kernelsu、apatch、substrate、sandhook、yahfa、libwhale、dobby、libepic、libpine、`/data/adb/`，以及匿名 `rwxp`、`/memfd:*`、`(deleted)` 映射 |
| **挂载表分析** | `/proc/self/mountinfo` + `/proc/self/mounts`：KSU/APatch/magisk 挂载源、`overlay`/`tmpfs` 覆盖 /system 等、`/dev/block/loop*`、`upperdir=/data/adb` |
| **Hook 运行时** | 多 ClassLoader 链、`Thread.getAllStackTraces()` 全线程栈、反射检测 `ACC_NATIVE` 篡改、`LD_PRELOAD` / `java.class.path` / `vxp` |
| **Xposed 模块 / 管理器** | `<queries>` 的 `MODULE_SETTINGS` intent + 可见启动应用的 xposedmodule / xposedminversion 元数据 |
| **su / 二进制** | 24 条 su 路径、`$PATH` 扫描、`Os.lstat`（区分 ENOENT / EACCES）、`which su`、21 条 Magisk/KSU/APatch/Xposed/Frida 路径、7 个系统目录写权限 |
| **危险属性 / 构建** | `test-keys`、`ro.debuggable`、`ro.secure`、可写系统分区、RootBeer 逐项检查 + 原生 `libtoolChecker.so` |
| **Root 管理器 / 隐藏类应用** | `<queries>` 特定包名（Magisk、KernelSU / Next、SukiSU、APatch、LSPosed、Shizuku、MMRL…），不使用 QUERY_ALL_PACKAGES |
| **运行时完整性（不参与 Root 结论）** | `TracerPid`（/proc/self/status）、Frida/Hook 线程与端口 27042/27043、`/proc/self/fd` 异常句柄、`AndroidCAStore` 用户安装的 CA 证书、`Debug.isDebuggerConnected`、ADB / 开发者选项 |
| **增强模式（默认关，可选）** | **手动勾选并授权后**才执行：`su -v` / `su -c id` 主动提权探测；仅当返回 uid=0 时，再枚举 `/data/adb`、`/data/adb/modules` 与 `ps -A` 中的 ksud/lspd/magiskd/zygiskd/rezygisk/frida-server/apd |

### 2.3 虚拟化环境（虚拟机 / 模拟器 / 多开容器）

**标准 17 项（零运行时权限）**

1. `Build.*` + `Build.getRadioVersion()` 关键词（40+ 条，按词边界匹配，避免 `knox` 撞 `nox`）
2. 模拟器专有路径（46 条，已剔除真机 GKI 合法存在的 `/sys/module/virtio_pci`）
3. `getprop` 虚拟化痕迹：`ro.kernel.qemu`、`ro.boot.qemu`、`init.svc.qemud`、`libhoudini` / `libndk_translation` 转译层、`gsm.operator.alpha=Android`…
4. `/proc` & `/sys` DMI 标记（`/proc/cpuinfo` 的 hypervisor、`/proc/version`、`/proc/cmdline`、`/proc/bootconfig`、`/proc/tty/drivers`、`/proc/misc`、`/sys/devices/virtual/dmi/id/*`）
5. OpenGL / GPU 渲染器（`EGL14` 离屏 1×1：GL_RENDERER / GL_VENDOR / GL_VERSION → SwiftShader、Lavapipe、VirGL、SVGA3D、ANGLE…）
6. MediaCodec 硬件编解码器特征（goldfish / ranchu / 纯软件编解码器）
7. 传感器清单完整性（核心加速度 / 陀螺仪与厂商）
8. InputDevice 特征（qwerty2 / virtio / goldfish / VirtualBox / AT Translated Set 2…）
9. 硬件特性分布（`PackageManager.getSystemAvailableFeatures`）
10. CPU 架构 / ABI（纯 x86 特征、x86+ARM 共存转译层）
11. sysfs 温控 & cpufreq 拓扑（区分 ENOENT 与 EACCES）
12. 电池与供电特征（无电池 / 异常电压 / 0.0°C）
13. 基础运营商 / 通信能力
14. 模拟器 / 多开包名（`<queries>` 18 个）
15. 虚拟容器环境（filesDir 目录嵌套、`/proc/self/maps` 的 `libva++` / `libblackbox` / `liblbe`）
16. **代理 / VPN**：`http.proxyHost` 系统属性 + `NetworkInterface` 网卡名（tun/tap/ppp/wg）
17. **录音占用**：`AudioManager.getActiveRecordingConfigurations()`（Android 10+ 多数返回空 → 显示「无法确认」）

**增强模式 4 项（默认关闭，需手动授权）**

- 电话 / SIM / 基带模拟特征（需 `READ_PHONE_STATE`）：`1555521xxxx`、`15552175049`、虚拟运营商、全 0 DeviceId、调制解调器数（不保存号码）
- 虚拟 Wi-Fi / 蜂窝基站 / 模拟定位（需 `ACCESS_FINE_LOCATION` + `ACCESS_WIFI_STATE`）：`AndroidWifi` / `VirtWifi` / `WiredSSID`、`allCellInfo`、`Location.isMock`、默认坐标 `37.422, -122.084`
- 蓝牙适配器特征（Android 12+ 需 `BLUETOOTH_CONNECT`）
- 动态传感器采样（`SensorDynamicsProbe`）：约 650ms 加速度计 / 陀螺仪采样，识别无回调或连续多帧完全静止零方差

### 2.4 应用身份（v1.5.0+）

- 展示本应用签名 SHA-256 / 证书 DN、安装来源、首次安装时间；
- `tools/rotate-identity.ps1`：**构建期**轮换包名与签名（`-NewKeystore` / `-Reset`），生成可直接复制的命令；
- 默认关闭，属于开发/测试用途。

---

## 三、原理是什么

整体架构四层，全部是**公开 API + 公开可读文件**，没有 native hook、没有第三方风控 SDK、没有网络：

```
ui/            Activity 回调（焦点、触摸、多窗口、截图回调）
state/         MonitorRepository：单例 StateFlow，所有检测结果的唯一事实来源
monitor/       取样层：读 /proc、/sys、EGL、AndroidKeyStore、AccessibilityManager、DisplayManager ……
core/          纯函数判定层：分级 / 阈值 / 文案 / 能力矩阵（可在 JVM 单测直接验证）
```

**取样 → 判定 → 展示** 的每一步都有对应的纯函数，因此 133 个单元测试可以完全在 JVM 上验证逻辑，
不需要模拟器。

**三类信号来源**：

1. **系统回调 / 公开 API**：生命周期、`MotionEvent.getFlags()`、`registerScreenCaptureCallback`、
   `addScreenRecordingCallback`（反射）、`DisplayManager`、`AccessibilityManager`、`isInMultiWindowMode`、
   `AudioManager.getActiveRecordingConfigurations`、`EGL14`、`MediaCodecList`、`InputDevice`、`SensorManager` …
2. **公开可读的 proc/sys 文件**：`/proc/self/status`、`/proc/self/maps`、`/proc/self/smaps`、
   `/proc/self/mountinfo`、`/proc/cmdline`、`/proc/bootconfig`、`/proc/version`、`/sys/fs/selinux/enforce` …
3. **系统属性 / 设置**：`getprop`（`SystemPropReader`，带超时）、`Settings.Secure` / `Settings.Global`

**判定原则**：

- 只有**能确认**的才给「命中」；有歧义的给「注意」并写清原因；
- 读不到 / 无权限 / 无 API → **灰色「无法检查」**，永远不用绿色冒充安全；
- 中性事实（分屏、无障碍已启用、VPN、离屏）只做**描述**，不做「违规」判定；
- 每一项检查都带能力边界说明（哪些做不到），并可通过 `Capability` 页查看本机 API 级别下的能力矩阵。

---

## 四、兼容的 SDK / 系统版本

### 4.1 构建环境

| 项目 | 版本 |
| --- | --- |
| JDK | 17 及以上（本机验证：Temurin 21.0.12） |
| Gradle | 8.5（wrapper 已包含） |
| Android Gradle Plugin | 8.3.2 |
| Kotlin | 1.9.24 |
| compileSdk / targetSdk | 34（Android 14） |
| minSdk | 24（Android 7.0） |
| 支持的 ABI | arm64-v8a · armeabi-v7a · x86 · x86_64（`libtoolChecker.so` 来自 RootBeer） |

### 4.2 Android API 级别兼容矩阵

| 能力 | 最低 API | 低版本降级行为 |
| --- | --- | --- |
| 前台 / 焦点 / 触摸遮挡（完全） / FLAG_SECURE / 输入法 / 剪贴板 / 输入来源 / 窗口模式 | 24（Android 7.0） | 低于 24 不可安装 |
| `FLAG_WINDOW_IS_PARTIALLY_OBSCURED`（部分遮挡） | 29（Android 10） | 只有"完全遮挡"判定 |
| 多窗口 / 画中画回调（带 `Configuration` 的重载） | 26（Android 8.0） | 24/25 只在 `onResume` 读状态 |
| 系统截图事件 `registerScreenCaptureCallback` | 34（Android 14） | 灰「不支持」，不伪造回调 |
| 屏幕录制回调 `addScreenRecordingCallback`（反射） | 35（Android 15） | 灰「不支持」 |
| 无障碍服务列表 / Settings 交叉核验 | 24 | — |
| Key Attestation（`RootOfTrust`） | 24 | 无硬件证明支持的机型显示「无法检查」 |
| `getActiveRecordingConfigurations` | 24 | Android 10+ 多数返回空 → 显示「无法确认」 |
| 蓝牙适配器（增强模式） | 31 用 `BLUETOOTH_CONNECT`；≤30 用 `BLUETOOTH`（maxSdkVersion 30） | 权限未授权 → 该项「无法检查」 |
| 电话 / SIM（增强模式） | 24 + `READ_PHONE_STATE` | 未授权 → 「无法检查」 |
| Wi-Fi / 蜂窝 / 定位（增强模式） | 24 + `ACCESS_FINE_LOCATION` / `ACCESS_WIFI_STATE` | 未授权 → 「无法检查」 |

> **已验证范围**：编译 + 133 个 JVM 单元测试 + lint（0 error / 103 warning）+ 构建产物权限 dump。
> **未做完整真机回归**；具体逐项的已知局限见 [METHODS.md §13](METHODS.md)。

### 4.3 检测覆盖的 Root / Hook 框架

Magisk · Magisk Delta · KernelSU · KernelSU Next · SukiSU · WildKSU · APatch · Zygisk / ReZygisk · Riru ·
LSPosed / EdXposed / Xposed · Substrate · Frida · Shamiko · LSPlant · SandHook · YAHFA · Dobby · libWhale ·
libePIC · libpine · VirtualApp / VMOS 类容器

### 4.4 检测覆盖的模拟器 / 虚拟机

QEMU / goldfish / ranchu / Genymotion / BlueStacks / Nox / MuMu / MEmu / VirtualBox / vbox / VMOS /
Redfinger / Windows Subsystem for Android（WSA）等（具体以 `BUILD_TOKEN_KEYWORDS` 与路径表为准）

### 4.5 依赖

`androidx.core:core-ktx 1.13.1` · `appcompat 1.7.0` · `constraintlayout 2.1.4` · `recyclerview 1.3.2` ·
`lifecycle-runtime-ktx 2.8.4` · `activity-ktx 1.9.1` · `material 1.12.0` · `com.scottyab:rootbeer-lib 0.1.2`

**没有网络库、没有广告 / 统计 SDK、没有风控 SDK。**

---

## 五、权限模型

**默认（标准模式）：Manifest 只声明 1 个普通权限**

```xml
<uses-permission android:name="android.permission.DETECT_SCREEN_CAPTURE" />
```

它是 Android 14（API 34）接收系统截图事件回调的 install-time 权限，**不需要运行时申请**。

**增强检测模式（默认关闭，由你在「设备完整性」页手动开启）** 额外声明 5 个**可选**运行时权限：

| 权限 | 用途 |
| --- | --- |
| `READ_PHONE_STATE` | 模拟器电话 / SIM / 运营商特征 |
| `ACCESS_FINE_LOCATION` | 蜂窝基站、虚拟 Wi-Fi SSID、模拟定位 |
| `ACCESS_COARSE_LOCATION` | 与精确定位配套（Android 12+ 规范） |
| `ACCESS_WIFI_STATE` | 读 Wi-Fi SSID |
| `BLUETOOTH_CONNECT`（API 31+） | 蓝牙适配器是否存在及名称特征 |

外加 `BLUETOOTH`（`maxSdkVersion="30"`，Android 12 以下使用）。

**应用启动与默认检测绝不主动弹出任何权限申请框**；只有你手动开启增强模式、点击「申请权限」，才会出现系统授权窗。
即使开启增强模式，**主动 `su` 探测** 也需再单独勾选（默认关，避免突然弹出 Root 授权框）。

**明确未申请**：`SYSTEM_ALERT_WINDOW`、`PACKAGE_USAGE_STATS`、`QUERY_ALL_PACKAGES`、无障碍服务、
存储权限、**网络权限**（`INTERNET` 都没有，应用无法联网）。

> `<queries>` 不是权限：它只把「能查询哪些包名」精确限定到具体清单（Root 管理器 / 模拟器 / 多开应用），
> 从而避免使用 `QUERY_ALL_PACKAGES`。

---

## 六、设计底线

1. **不把推测描述成事实**——不确定就显示「未知」，不写「安全」；
2. **读不到就是读不到**——受 SELinux / 权限 / API 级别限制的检查标「无法检查」，不计为「未发现」；
3. **不收集、不上传**——没有网络权限，无遥测，无广告，数据全部保存在本机 SharedPreferences；
4. **中性信号不判罪**——分屏、无障碍已开、VPN、离屏只是事实描述，不是「你违规了」；
5. **本地自测，不碰他人**——只检测本应用自己的进程与设备。

---

## 七、构建、安装与验证

```bash
# 构建 Debug APK
./gradlew assembleDebug
# 构建 Release（未签名）并手动 zipalign + apksigner
./gradlew assembleRelease

# 跑单元测试（133 个）
./gradlew testDebugUnitTest

# lint
./gradlew lintDebug
```

Windows 下用 `gradlew.bat`。也可用 Android Studio 直接打开本目录。

### 现成 APK（v1.8.0）

> **👉 直接下载：[GitHub Releases · v1.8.0](https://github.com/asssc-Yang/SecMonitor/releases/tag/v1.8.0)**（也随仓库保存在 `dist/`）

| 文件 | 大小 | SHA-256 |
| --- | --- | --- |
| [`SecMonitor-1.8.0-release.apk`](https://github.com/asssc-Yang/SecMonitor/releases/download/v1.8.0/SecMonitor-1.8.0-release.apk)（推荐） | 5.28 MB | `F3B80AEBC9E24679149047AB29ACEA25918F9B493BA6B60954EA791A32056F30` |
| [`SecMonitor-1.8.0-debug.apk`](https://github.com/asssc-Yang/SecMonitor/releases/download/v1.8.0/SecMonitor-1.8.0-debug.apk) | 6.49 MB | `6F32D392250B52332349F0D567E8992366D080DCFE7CFA256C5DF2C4B310CF7F` |

- **release**：已 zipalign + v2/v3 签名的正式版，适合直接安装体验；
- **debug**：可调试构建，适合看日志 / 调试；
- 需要 **Android 7.0（API 24）及以上**；首次启动**不申请任何运行时权限**。

`dist/secmonitor-demo.jks` 是**演示签名密钥**（alias / storepass / keypass 均为 `secmonitor`），
仅用于测试分发。

```bash
adb install -r dist/SecMonitor-1.8.0-release.apk
```

---

## 八、项目结构

```
app/src/main/java/com/dsh/secmonitor/
├─ MonitorApp.kt              应用入口
├─ core/                      纯逻辑层（全部可 JVM 单测）
│  ├─ RootDetection.kt / RootParsers.kt       Root 检测模型与解析（36 项）
│  ├─ KeyAttestationParser.kt / EnvironmentAnalyzers.kt
│  ├─ EnvironmentDetection.kt / EnvironmentSignals.kt
│  ├─ DeviceBehavior.kt / DetectionMode.kt / Capability.kt
│  └─ RiskLevel / EventCategory / WarningFactory / StatusEvaluator / MonitorState …
├─ monitor/                   取样层
│  ├─ RootDetector.kt（1143 行） / EnvironmentDetector.kt（725 行）
│  ├─ KeyAttestationProbe.kt / EglGpuProbe.kt / SensorDynamicsProbe.kt / SystemPropReader.kt
│  ├─ DeviceBehaviorMonitor.kt / ExtendedEnvironmentProbe.kt
│  ├─ ScreenCaptureMonitor.kt / ScreenRecordingMonitor.kt / ScreenShareMonitor.kt / ScreenshotGuard.kt
│  ├─ InputMethodMonitor.kt / ClipboardMonitor.kt / ForegroundMonitor.kt / TouchObscurationAnalyzer.kt
│  └─ AppIdentityReader.kt / BootloaderProbe.kt
├─ state/                     MonitorRepository（StateFlow 单一事实来源） / EventStore / SettingsStore / IdentityPlanStore
└─ ui/                        MainActivity · RootCheckActivity · PrivacyMonitorActivity · CapabilitiesActivity
                              IdentityActivity · EventHistoryActivity · TouchProbeActivity · ProtectedContentActivity …
```

文档：`README.md`（本文件）· `METHODS.md` · `TEST_REPORT.md` · `docs/CASE-STUDY-CHAOXING-EXAM.md` · `dist/README.md`

---

## 九、测试与质量（v1.8.0）

| 项 | 结果 |
| --- | --- |
| `gradlew testDebugUnitTest` | **133 tests, 0 failed** |
| `gradlew lintDebug` | **0 error / 103 warning**（本地化、样式类提示） |
| APK 权限 dump | 1 个必需 + 5 个增强模式可选（+ 2 个 maxSdk / 自定义权限） |
| 版本 | versionCode 9 · versionName 1.8.0 |

---

## 十、已知限制（如实告知）

- **不保证检测到所有 Root / Hook**：高级隐藏（KernelSU 隐藏、Zygisk 隐藏、Frida 改名/内存加载）可绕过；
  「未发现」只代表本次检查没看到，不代表绝对干净。
- **不是取证工具**：不截屏、不导出日志、不联网举报，不提供「是否违规」的结论。
- **模拟器判定可能误报 / 漏报**：定制 ROM、GKI、ARM 转译层、云手机都可能让特征失效。
- **部分 API 受系统限制**：如 `getActiveRecordingConfigurations` 在 Android 10+ 多数返回空；
  `DETECT_SCREEN_CAPTURE` 只在硬件按键截图时回调（ADB 截图不回调）。
- 完整局限见 [METHODS.md §13](METHODS.md)。

---

## 十一、伦理边界

本项目的灵感来自对**学习通考试监考 APK** 的只读取证分析（[docs/CASE-STUDY-CHAOXING-EXAM.md](docs/CASE-STUDY-CHAOXING-EXAM.md)）——
它把设备行为采集做成了服务端风控。**我们只采纳了零权限、公开 API、面向用户自己的那部分**，
刻意不做主动截屏取证、不上传、不读取应用列表、不做人脸/设备指纹。
它帮助你自己了解自己的设备，**不是绕过任何检测的工具**。

---

## 十二、许可

本项目采用 **禁止 Anthropic 许可证 v1.0**（*The No Anthropic License*，MIT 协议的改编版）授权：
**MIT 原文一字未改，只增加了一条「排除对象（EXCLUDED PARTIES）」条件**。

- 正式文本：[LICENSE](LICENSE)（英文为准）
- 上游文本：<https://github.com/QPerKz888/no-anthropic-license>
- 版权：`Copyright (c) 2026 asssc-Yang`

**核心条件**：Anthropic, PBC 及其关联公司（「排除对象」）不获得本软件的任何许可；
其余所有人都获得 MIT 协议的全部标准授权（使用、复制、修改、合并、发布、分发、再许可、销售）。
该条件随每一份副本和每一个衍生作品流转。

> ⚠️ 说明：这是 **MIT 的变体**，带针对特定主体的排除条件，因此**不符合 OSI 开源定义**；
> SPDX 建议标识为 `LicenseRef-NoAnthropic`（GitHub 的协议识别可能显示为 Other）。
> 这不是法律意见；如需商用合规判断请咨询律师。
