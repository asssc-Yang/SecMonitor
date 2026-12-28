# 检测方法与原理（METHODS）

> 本文档对应 **SecMonitor v1.4.0** 的**实际实现代码**，逐个检测项说明：观测点（具体路径 / API / 字段）、判定规则（含精确阈值）、为什么有效、以及它测不到什么。
> 每节末尾标注代码位置。文档与代码不一致时，以代码为准。

---

## 0. 通用设计原则（先看这一节）

### 0.1 三个分离：观测 → 判定 → 结论

每一项检测都拆成三层，互不混淆：

| 层 | 内容 | 例子 |
| --- | --- | --- |
| **观测** | 系统实际报告了什么（原始值） | `flags=0x1`、`flash.locked=0`、命中路径 `/system/xbin/su`、`Build.HARDWARE=goldfish` |
| **判定** | 这些观测在各检查项里意味着什么 | 该项为「命中 / 未发现 / 无法检查」，并带强度「强 / 中 / 弱」 |
| **结论** | 汇总成红色 / 橙色 / 黄色 / 蓝色 / 灰色 | 由 `*AssessmentEvaluator` 纯函数计算 |

**观测证据必须出现在界面上**，不允许只给一个「是 / 否」——否则用户无法核对，也无法理解误报。

### 0.2 灰色未知原则

**无法判断时一律显示灰色「未知 / 无法检查」，绝不显示绿色「安全」，也绝不显示红色「风险」。**
三类情况都属于灰色：

1. 尚未收到系统回调（如焦点状态、录制状态未上报）；
2. 检测能力受限（如 API 版本不够、原生库加载失败）；
3. **本项检查根本没有执行**——「无法检查」与「未发现」含义完全不同，混用就是谎报。

### 0.3 只用公开 API 与公开文件

- 不依赖 root、无障碍服务、`@hide` 接口；
- 需要系统信息时，优先读取**公开可读的文本文件**（`/proc/*`、`/sys/*`、`/dev` 下的设备节点），而不是反射隐藏类；
- 只有一处例外：Android 15 的 `WindowManager.addScreenRecordingCallback` 是**公开 API**，但 compileSdk 为 34 时尚不在 SDK 中，因此用反射调用（不是 `@hide` 接口）。

### 0.4 关键时间与容量参数（全部集中在常量里）

| 参数 | 值 | 位置 | 作用 |
| --- | --- | --- | --- |
| 焦点丢失确认延迟 | **800 ms** | `MonitorRepository.FOCUS_CONFIRM_DELAY_MS` | 切到其他应用时焦点会先丢再进后台，延迟确认可避免误报 |
| 警告「暂时隐藏」时长 | **10 分钟** | `MonitorRepository.HIDE_WARNING_DURATION_MS` | 隐藏不等于解除，到期自动恢复显示 |
| 事件去重窗口 | **1000 ms** | `EventLogPolicy.DEDUPE_WINDOW_MS` | 同类别 + 同等级 + 同结果在窗口内只记一条 |
| 本地事件上限 | **200 条** | `EventLogPolicy.MAX_EVENTS` | 超出裁剪最旧记录 |
| 界面刷新节拍 | **3000 ms** | `MainActivity.TICK_INTERVAL_MS` | 刷新状态时间、处理隐藏到期 |
| 隐私类检测项刷新间隔 | **10000 ms** | `MonitorRepository.PRIVACY_REFRESH_INTERVAL_MS` | 输入法 / 显示设备低频刷新 |
| 输入法通道判定窗口 | **30 ms** | `PasteAwareEditText.IME_CHANNEL_WINDOW_MS` | 兼容异步分发实现 |
| 触摸二次校验窗口 | **1500 ms** | `TouchProbeActivity` | 敏感操作点击时回看最近一次触摸是否被标记 |

---

## 1. 自身应用前台状态与窗口焦点

**观测点**

| 观测 | API |
| --- | --- |
| Activity 生命周期 | `Application.registerActivityLifecycleCallbacks`（`onActivityStarted/Resumed/Paused/Stopped`） |
| 前台判定 | 已 `start` 且未 `stop` 的 Activity 计数 **> 0** |
| 窗口焦点 | `Activity.onWindowFocusChanged(hasFocus)` |

**判定规则**

| 状态 | 结论 | 颜色 |
| --- | --- | --- |
| 已收到生命周期回调前 | 状态初始化中 | 灰 |
| 前台 + 焦点已确认 | 前台正常 | 绿 |
| 前台 + 焦点已丢失 | 窗口焦点已变化（并写明「不能据此确认存在悬浮窗」） | 黄 |
| 前台 + 焦点未确认 | 窗口焦点状态未知 | 灰 |
| 全部 Activity 已 stop | 应用不在前台（**状态变化，不是悬浮窗风险**） | 灰 |

关键细节：
- `onResume` 时焦点状态**先置为未知**，等 `onWindowFocusChanged` 确认，避免沿用上一页的旧结论；
- 焦点丢失后延迟 **800 ms** 再确认：因为按 Home 键的顺序是「失焦 → onPause → onStop」，立即记录会产生大量误报；
- 应用进入后台时，焦点警告**自动归档**（此时「当前窗口」已不存在），并写入一条灰色的「应用进入后台」记录。

**测不到什么**：系统弹窗、输入法、多窗口 / 分屏、应用内对话框都会导致焦点变化，因此焦点丢失只能给黄色提示，**不能作为存在悬浮窗的证据**。

> 代码：`monitor/ForegroundMonitor.kt`、`ui/BaseMonitoredActivity.kt`、`core/StatusEvaluator.kt`

---

## 2. 触摸遮挡（点击劫持风险）

**观测点**

| 观测 | 来源 | API 级别 |
| --- | --- | --- |
| `MotionEvent.getFlags()` | 系统在触摸事件上附带的安全标志 | getFlags API 9 |
| `FLAG_WINDOW_IS_OBSCURED = 0x00000001` | 完全遮挡 | API 1 |
| `FLAG_WINDOW_IS_PARTIALLY_OBSCURED = 0x00000002` | 部分遮挡 | API 29 |
| 框架层过滤回调 | `View.onFilterTouchEventForSecurity(MotionEvent)` | 全程可用 |
| 控件级防护 | `View.setFilterTouchesWhenObscured(true)` | — |
| 拦截点 | `Activity.dispatchTouchEvent`（**早于所有子 View**） | — |

**判定规则**

- 只在 `ACTION_DOWN` / `ACTION_POINTER_DOWN` 上判定（MOVE/UP 不判定，避免同一次手势刷出一堆记录）；
- `flags & 0x1 != 0` → 完全遮挡（红，强）；`flags & 0x2 != 0`（API 29+）→ 部分遮挡（橙）；
- 两者都不为真 → 「当前事件未报告遮挡」（绿）；从未发生触摸 → 「暂无可判断的触摸事件」（灰）。

**拦截策略**

| 情况 | 行为 |
| --- | --- |
| 完全遮挡且开关开启 | `dispatchTouchEvent` 直接 `return true` 消费事件 → **子 View 根本收不到**，敏感操作不会执行 |
| 部分遮挡 | 默认只警告不拦截（可通过开关改成拦截） |
| 敏感按钮 | 额外叠加 `setFilterTouchesWhenObscured(true)`，由框架层过滤；并重写 `onFilterTouchEventForSecurity` 把「系统过滤了一次遮挡触摸」上报给面板 |
| 敏感操作点击时 | 再做一次应用层校验：最近 1500 ms 内若有过遮挡标记，直接拒绝执行并记录「已拦截」 |

**为什么有效**：标志由系统在事件分发给应用之前写入，应用无法伪造；框架级过滤发生在 `View.dispatchTouchEvent` 内部，绕过它需要改框架。

**测不到什么**（界面上已写明）：
- 只在触摸发生时才有结论，**没有触摸就没有结论**；
- 只能说明「这次触摸可能被其他窗口遮挡」，**无法指出是哪个应用**；
- Android 12（API 31）起系统会默认拦截来自其他 UID 不可信覆盖层的触摸，对系统弹窗（SAW）与窗口动画仅拦截不透明度 ≥ 0.8 的覆盖层，因此完全遮挡标志出现的频率明显下降，**不能因此认为设备上没有悬浮窗**。

> 代码：`monitor/TouchObscurationAnalyzer.kt`、`ui/BaseMonitoredActivity.kt`、`ui/SensitiveActionButton.kt`

---

## 3. 截图防护（FLAG_SECURE）

**观测点 / 方法**：`WindowManager.LayoutParams.FLAG_SECURE`，通过 `window.addFlags / clearFlags` 设置；实际是否生效用 `window.attributes.flags and FLAG_SECURE` 回读校验。

**应用时机**：`onCreate` 与 `onResume` 各应用一次（屏幕旋转、深浅色切换、Activity 重建都会重新执行），并订阅全局开关在变化时立即应用到当前窗口。

**能阻止**：系统截图、录屏（内容为空白）、最近任务列表预览。
**不能阻止**：外部相机拍摄屏幕、已获取高权限的设备、部分定制系统，以及某些截屏工具。

> 代码：`monitor/ScreenshotGuard.kt`、`ui/BaseMonitoredActivity.applySecureFlag()`、`ui/ProtectedContentActivity.kt`

---

## 4. 系统截图事件（Android 14+）

**观测点**

| 项 | 值 |
| --- | --- |
| 权限 | `android.permission.DETECT_SCREEN_CAPTURE`（**install-time**，无需运行时申请） |
| 注册 | `Activity.registerScreenCaptureCallback(Executor, Activity.ScreenCaptureCallback)`，在 `onStart` |
| 注销 | `unregisterScreenCaptureCallback(...)`，在 `onStop` |
| 回调 | `onScreenCaptured()`（**不提供任何截图内容**） |

**判定**：回调触发即写一条红色「风险事件」记录并弹红色横幅；红色表示「需要关注的风险事件」，不等于恶意行为。

**测不到什么**：
- 只在用户通过**特定硬件按键组合**截图时回调；
- ADB、测试命令、仪器测试触发的截图**不会**回调；
- 开启 `FLAG_SECURE` 后，**不能假定每次截图尝试都一定触发回调**；
- 不提供图片，因此无法知道截到了什么。

> 代码：`monitor/ScreenCaptureMonitor.kt`

---

## 5. 屏幕共享 / 投屏 / 录屏

两条独立的线索，互为补充。

### 5.1 系统录制状态回调（最准确，Android 15 / API 35+）

| 项 | 值 |
| --- | --- |
| API | `WindowManager.addScreenRecordingCallback(Executor, Consumer<Integer>)`（公开 API，API 35 引入） |
| 调用方式 | 反射（compileSdk 34，方法签名已用 javap 与 SDK 元数据核实：2 个参数、`Consumer<Integer>`、返回 int） |
| 状态值 | `SCREEN_RECORDING_STATE_NOT_VISIBLE = 0`、`SCREEN_RECORDING_STATE_VISIBLE = 1` |
| 用途 | 1 = 系统报告本应用所在屏幕正在被录制 / 投屏 / 共享 → **红色风险事件** |
| 低版本 | 不注册任何回调，界面显示灰色「不支持」，**不伪造结果** |

线程处理：反射传入的 `Executor` 内部用 `Handler(Looper.getMainLooper())` 派发，避免依赖 `Context.getMainExecutor()`（API 28）。

### 5.2 额外显示设备扫描（间接线索，全版本）

| 项 | 值 |
| --- | --- |
| API | `DisplayManager.getDisplays()` + `registerDisplayListener`（API 17+，无权限） |
| 判定 | 出现 `displayId != Display.DEFAULT_DISPLAY` 且 `isValid` 的设备 → **黄色「需要注意」** |
| 证据 | 原样列出每个设备的 `#id 名称（状态 X · flags=0xN）` |

**测不到什么**：
- 无线投屏与外接显示通常会新增显示设备，但部分系统的投屏使用**私有虚拟显示**，普通应用看不到；
- 反过来，部分系统会**常驻**一个虚拟显示，会被本项看到 → 因此只给黄色，并原样列出设备交由用户判断；
- 系统**不提供**「是哪个应用在录制」；
- 外部相机拍摄屏幕无法被任何 API 检测。

> 代码：`monitor/ScreenRecordingMonitor.kt`、`monitor/ScreenShareMonitor.kt`、`core/PrivacyClassifiers.kt`（`DisplayShareClassifier`）

---

## 6. 输入法（IME）

**观测点**

| 观测 | 来源 | 需要权限 |
| --- | --- | --- |
| 系统默认输入法 | `Settings.Secure.getString(resolver, Settings.Secure.DEFAULT_INPUT_METHOD)` | 否（读系统设置有公开入口） |
| 默认输入法变更 | `ContentObserver` 监听 `Settings.Secure.getUriFor(DEFAULT_INPUT_METHOD)` | 否 |
| 已安装 / 已启用输入法 | `InputMethodManager.getInputMethodList()` / `getEnabledInputMethodList()` | 否 |
| 是否系统预装 | `InputMethodInfo.getServiceInfo().applicationInfo.flags` 中的 `FLAG_SYSTEM` / `FLAG_UPDATED_SYSTEM_APP` | 否（对象由系统直接给出，不受包可见性限制） |
| 当前子类型（语言） | `getCurrentInputMethodSubtype()` + `getDisplayName(...)` | 否 |
| 软键盘是否可见 | `WindowInsetsCompat.isVisible(WindowInsetsCompat.Type.ime())` | 否 |

**判定规则**

| 情况 | 结论 | 颜色 |
| --- | --- | --- |
| 默认输入法为系统预装 | 正常（并注明「不代表该输入法一定安全」） | 绿 |
| 默认输入法为第三方 | 需要注意 + 说明「输入法在设计上可以读取键入内容」 | 黄 |
| 来源无法确认 | 未知 | 灰 |
| **默认输入法发生变化** | 需要注意 + 警告横幅（静默切换输入法是典型攻击手法） | 黄 |
| 软键盘可见 | 状态行提示「输入法面板已显示」 | 蓝 |

订阅方式：`ViewCompat.setOnApplyWindowInsetsListener(contentView)` 内读取 IME 可见性，并返回 `ViewCompat.onApplyWindowInsets(view, insets)` 保留默认行为。

**测不到什么**：
- Android 11 起支持**按应用分别选择输入法**，普通应用无法查询「正在服务当前输入框的那个输入法」，界面只能显示系统默认输入法；
- **无法检测输入法是否在记录 / 上传键入内容**——这在系统设计上对普通应用不可见。

> 代码：`monitor/InputMethodMonitor.kt`、`core/PrivacyClassifiers.kt`（`ImeClassifier`）

---

## 7. 剪切板

**观测点**

| 观测 | 方法 | 说明 |
| --- | --- | --- |
| 变化通知 | `ClipboardManager.addPrimaryClipChangedListener` | 只在**应用界面处于前台期间**注册，离开前台即注销 |
| 内容类型 | `getPrimaryClipDescription()` → `mimeTypeCount` / `getMimeType(i)` | **只读描述** |
| 敏感标记 | `ClipDescription.getExtras()` → `EXTRA_IS_SENSITIVE`（值为 `android.content.extra.IS_SENSITIVE`，API 33 引入） | — |
| 分类状态 | `getClassificationStatus()`（API 31+，已做版本判断） | — |

**刻意不做的事**：**从不调用 `getPrimaryClip()`**。原因有三：拿不到内容就不需要为用户数据承担保管责任；不会触发系统「应用已读取剪切板」提示；符合「只读元数据」的最小必要原则。

**判定规则**

| 情况 | 结论 | 颜色 |
| --- | --- | --- |
| 描述不可读（Android 10+ 且应用不在焦点时系统限制） | 未知，明确写「既不代表安全，也不代表存在风险」 | 灰 |
| 被系统标记为敏感 | 需要注意 + 横幅 | 黄 |
| 本应用写入（测试按钮） | 正常（用于验证检测链路） | 绿 |
| 外部写入 | 需要注意 + 写明「无法得知是哪个应用写入，也无法检测有谁读取过」 | 黄 |

**测不到什么**：无法得知写入者，**更无法检测「谁读取了剪切板」这一行为本身**；后台发生的剪切板变化不会被记录。

> 代码：`monitor/ClipboardMonitor.kt`、`core/PrivacyClassifiers.kt`（`ClipboardClassifier`）

---

## 8. 输入来源：键入 vs 粘贴

**核心原理**：Android 上两者走**两条不同的通道**。

| 通道 | 路径 |
| --- | --- |
| 键入（含候选词、输入法自带剪贴板） | 输入法 → `InputConnection.commitText / setComposingText / sendKeyEvent` → 改写 `Editable` |
| **系统粘贴** | 长按菜单 / 浮动工具栏 / Ctrl+V → `TextView.onTextContextMenuItem(android.R.id.paste)` → **直接改写 Editable，不经过 InputConnection** |
| 拖拽 | `View.onDragEvent` |
| 程序设置 | 代码 `setText()`、撤销/重做、Activity 重建恢复 |

**实现方法**

1. 重写 `onCreateInputConnection`，返回 `InputConnectionWrapper` 包装对象，在上述每个方法调用前后记录「输入法通道」标记（计数 + 30 ms 时间窗，兼容异步分发）；
2. 重写 `onTextContextMenuItem`：`android.R.id.paste (16908322)`、`pasteAsPlainText (16908337, API 23)` → 粘贴标记；`undo/redo (16908338/16908339)` → 程序标记；
3. 重写 `onDragEvent` → 拖拽标记；重写 `onRestoreInstanceState` → 程序标记；
4. `TextWatcher.afterTextChanged` 里按固定优先级归类：**清空 > 粘贴 > 拖拽 > 输入法通道 > 程序设置 > 来源未知**；
5. 粘贴片段用 `BackgroundColorSpan` 的子类 `PasteMarkSpan` 标记插入区间；「当前内容是否仍含粘贴片段」是**查询文本中现存的标记**，不是历史推断。

**测不到什么**（界面已写明）：输入法自带的剪贴板、常用语、联想词同样走 `commitText`，与人工敲键**无法区分**，会被显示为「键入」；自动填充、无障碍写入只能标为「来源未知」，**绝不猜成粘贴**。

> 代码：`ui/PasteAwareEditText.kt`、`core/InputOrigin.kt`

---

## 9. Root / 系统完整性（含 Bootloader）

### 9.1 RootBeer 逐项调用（引擎：`com.scottyab:rootbeer-lib:0.1.2`，Apache-2.0）

不调用 `isRooted()` 取一个布尔值，而是逐项调用它的方法，让每项都有独立结论与强度：

| 方法 | 强度 |
| --- | --- |
| `checkForSuBinary()`（+ 本项目的 su 路径扫描作为证据） | 强 |
| `checkSuExists()`（内部执行 `which su`） | 强 |
| `checkForMagiskBinary()` | 强 |
| `checkForDangerousProps()`（内部执行 `getprop`，检查 `ro.debuggable` / `ro.secure`） | 强 |
| `detectTestKeys()`（`Build.TAGS` 含 `test-keys`） | 强 |
| `checkForRootNative()`（JNI；**库加载失败时记为「无法检查」**） | 强 |
| `detectRootManagementApps()` / `detectRootCloakingApps()` | 中 |
| `checkForRWPaths()`（读 `/proc/mounts`，系统分区以 rw 挂载） | 中 |
| `checkForBusyBoxBinary()` / `detectPotentiallyDangerousApps()` | 弱 |

### 9.2 本项目补充的检查

| 检查 | 方法 |
| --- | --- |
| 现代 root 方案包名 | `PackageManager.getPackageInfo` 查 `me.weishu.kernelsu`、`com.rifsxd.ksunext`、`me.bmax.apatch`、`com.topjohnwu.magisk.debug`（需 `<queries>` 声明，**不是** `QUERY_ALL_PACKAGES` 权限） |
| su / Magisk 痕迹路径 | `File.exists()` 扫描 15 条 su 路径 + 8 条 Magisk/KernelSU 路径，**命中即把具体路径写进证据** |
| 调试器 | `Debug.isDebuggerConnected()` / `waitingForDebugger()`（运行时完整性，不参与 root 判定） |
| ADB / 开发者选项 | `Settings.Global` 的 `ADB_ENABLED` / `DEVELOPMENT_SETTINGS_ENABLED`（信息性） |

### 9.3 Bootloader 锁状态

**采样顺序**（优先不执行命令）：`/proc/cmdline` → `/proc/bootconfig` → `getprop`（兜底）。

**解析三个键**：

| 键 | 取值 | 含义 |
| --- | --- | --- |
| `androidboot.flash.locked` | `1` / `0` | bootloader 已锁定 / 已解锁 |
| `androidboot.verifiedbootstate` | `green` | 已锁定 + 官方签名（正常零售机） |
| | `yellow` | 已锁定，但使用**自定义密钥**（非厂商签名镜像） |
| | `orange` | **已解锁** |
| | `red` | 验证启动失败（镜像被篡改） |
| `androidboot.veritymode` | `enforcing` / `disabled` | dm-verity 是否强制 |

**判定**：`flash.locked=0` 或 `verifiedbootstate=orange/red` → 强证据；`yellow` → 中等证据；`locked=1` 且 `green` → 未发现；**读不到或值不足 → 「无法检查」**。

**为什么不用 `SystemProperties`**：那是 `@hide` 接口；而上述三个值同时被内核以**纯文本**形式暴露在 `/proc/cmdline` 与 `/proc/bootconfig` 中，普通文件读取即可，无需权限、无需 shell。

### 9.4 结论分级与执行线程

- 命中任一强证据 → **红色「检测到 root 迹象」** + 警告横幅；
- 只有中/弱证据 → **橙色**（也可能只是用户自己装了 root 管理应用）；
- 一项未命中 → **灰色「未检测到 root 迹象」**，并写明 Magisk DenyList / Zygisk / Root 隐藏应用都能让检查失效；
- **「无法检查」不计入「未发现」**，且在结论里提示「覆盖不完整」；
- 整个检测在**后台单线程**执行（`secmonitor-root-check`），因为 RootBeer 的两项检查会 fork 子进程执行 `which su` 与 `getprop`。

> 代码：`monitor/RootDetector.kt`、`monitor/BootloaderProbe.kt`、`core/RootDetection.kt`、`core/BootloaderState.kt`

---

## 10. 虚拟化环境（虚拟机 / 模拟器）

检查项参考 **[strazzere/anti-emulator](https://github.com/strazzere/anti-emulator)**（Apache-2.0，839★，2021 年后未更新）的检查分类，但**未引入其依赖**，改用公开 API + 公开文件路径重写。全部**不需要任何权限**（尤其不需要存储权限）。

### 10.1 六项检查

| # | 检查 | 取样点 | 判定（精确阈值） | 强度 |
| --- | --- | --- | --- | --- |
| 1 | 设备标识 | `Build.FINGERPRINT/HARDWARE/PRODUCT/MODEL/BRAND/MANUFACTURER/DEVICE/BOARD/BOOTLOADER/HOST` | 与 23 个关键词子串匹配；**FINGERPRINT 或 HARDWARE 命中 → 强**，其余字段命中 → 中 | 强/中 |
| 2 | 模拟器专有文件 | 17 条路径：`/dev/qemu_pipe`、`/dev/socket/qemud`、`/dev/qemu_trace`、`/sys/qemu_trace`、`/system/bin/qemud`、`/system/bin/androVM-prop`、`/system/bin/microvirt-prop`、`/system/bin/nox-prop`、`/system/bin/ttVM-prop`、`/system/lib(64)/libc_malloc_debug_qemu.so`、`/system/lib/libgoldfish-rild.so`、`/init.goldfish.rc`、`/init.ranchu.rc`、`/fstab.goldfish`、`/fstab.ranchu`、`/vendor/bin/qemu-props` | 任一存在即命中 | 强 |
| 3 | /proc 虚拟化标记 | `/proc/cpuinfo`、`/proc/version`、`/proc/cmdline`、`/proc/bootconfig` | 含 `hypervisor`/`qemu`/`goldfish`/`ranchu`/`virtualbox`/`vmware`/`microsoft-standard`/`kvm`/`bhyve` 之一；**证据附命中原始行** | 强 |
| 4 | 传感器完整性 | `SensorManager.getSensorList(TYPE_ALL)` | 总数 **0** → 强；核心 5 类（加速度/陀螺/磁力/距离/光线）**≤1 项**，或厂商含 `Android Open Source Project` → 中 | 强/中 |
| 5 | 硬件特性 | `PackageManager.hasSystemFeature`：电话/蓝牙/NFC/摄像头/触摸屏/麦克风 | **无触摸屏**，或缺失 **≥3 项** | 中 |
| 6 | CPU 架构 | `Build.SUPPORTED_ABIS` | 有 x86/x86_64 且**完全没有 arm*** | 中 |

**关键词表（23 个）**：`goldfish, ranchu, sdk_gphone, sdk_google, emulator, andy, ttvm, genymotion, bluestacks, bignox, nox, memu, ldplayer, mumu, microvirt, virtualbox, vmware, vbox, subsystem for android, cuttlefish, redroid, android x86, waydroid`

### 10.2 为什么这些点有效（分层视角）

```
宿主 hypervisor → /proc/cpuinfo 的 hypervisor 位（伪造需改内核/宿主）
  内核 / init   → /proc/cmdline、/proc/bootconfig（启动参数对齐很难）
    系统镜像    → Build.* 字段、/system 下模拟器专有文件（删掉就跑不起来）
      HAL / 硬件 → 传感器清单与厂商、hasSystemFeature、ABI（真机是实体芯片）
```

每一层单点都可伪造，**多层交叉不一致才是可靠信号**——所以本模块用 6 项独立取样，而不是押注某一个值。

### 10.3 分级

- 命中任一**强证据** → **橙色「检测到虚拟机 / 模拟器特征」** + 警告横幅，文案明确写「**这本身不是攻击**，但本应用其余结论可信度下降、可能被宿主观察」；
- 只有中/弱证据 → **黄色「疑似虚拟化环境」**（定制镜像、开发版固件也会命中）；
- 一项未命中 → **灰色「未检测到虚拟化环境特征」**（不等于设备一定是物理机）。

### 10.4 关于「存储权限」：刻意不申请

这些路径全在 `/dev`、`/proc`、`/sys`、`/system`，`File.exists()` 即可读取；`/sdcard` 反而因为分区存储基本读不到。申请 `READ_EXTERNAL_STORAGE` / `MANAGE_EXTERNAL_STORAGE` **拿不到任何额外信息**，只会多一个权限弹窗，并违反本项目「不申请与功能无关的特殊权限」的约束。

> 代码：`monitor/EnvironmentDetector.kt`、`core/EnvironmentDetection.kt`

---

## 11. 结论分级与警告生命周期

### 11.1 五级颜色

| 颜色 | 含义 | 典型场景 |
| --- | --- | --- |
| 绿 | 正常 | 前台有焦点；本次触摸未报告遮挡；未发现 root / 虚拟化迹象 |
| 蓝 | 防护状态 | 截图防护已开启；输入法面板可见 |
| 灰 | 状态变化 / 未知 / 能力限制 | 应用在后台；尚未确认；无法检查；系统不支持某能力 |
| 黄 | 需要注意 | 焦点丢失；部分遮挡；输入法切换；剪切板变化；疑似虚拟化 |
| 橙 | 潜在风险 | 完全遮挡被拦截；root 中低强度证据；确认的虚拟化环境 |
| 红 | 已检测到风险 | 系统截图回调；屏幕正在被录制共享；root 强证据；调试器连接 |

颜色**始终**与文字标签、图标同时出现（兼顾色觉障碍用户）。

### 11.2 警告的三条规则

1. **只有两种结束方式**：用户点「确认并归档」，或风险条件被重新验证为已解除（如重新获得焦点）；
2. **「暂时隐藏」≠ 风险解除**：隐藏 10 分钟后自动恢复，状态卡片会标注「警告已被用户暂时隐藏（风险未解除）」，历史记录不受影响；
3. **同类警告按 key 去重**：新的同类风险事件直接替换旧警告并重新可见，不会堆叠；事件记录另有 1 秒去重窗口与 200 条上限。

---

## 11.5 窗口模式 / 无障碍 / 离屏统计（v1.6.0）

| 检查 | 取样点 | 指标 | 等级 |
| --- | --- | --- | --- |
| 无障碍服务 | `AccessibilityManager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)`，并用 `Settings.Secure.enabled_accessibility_services` 交叉核验 | 已启用数量 + 服务名（包名） | 0 → 绿；>0 → 黄；读不到 → 灰 |
| 窗口模式 | `Activity.isInMultiWindowMode`、`isInPictureInPictureMode`、`onMultiWindowModeChanged`、`onPictureInPictureModeChanged`（2 参数重载为 API 26+，super 调用已做版本守卫） | 全屏 / 多窗口 / 画中画 | 全屏 → 绿；其余 → 黄 |
| 会话离屏 | 复用 `onActivityStarted/onActivityStopped` | 离屏次数、累计时长、最近离开/返回时间 | 0 次 → 绿；≥1 → 黄（中性描述） |
| 反调试 | `/proc/self/status` 的 `TracerPid` | 非 0 = 本进程被 ptrace 跟踪 | 命中 → 运行时完整性强证据 |

**三条设计约束**：① 全部零权限、公开 API；② 数据只存本机、不上传；③ 统计结果只做中性描述，**不给"是否违规"结论**（离屏、分屏本身都是正常使用行为）。

### 11.6 复刻项（v1.7.0）：环境与注入痕迹

| 检查 | 取样点 | 强度 | 边界 |
| --- | --- | --- | --- |
| Windows 安卓环境 | `Build.BRAND/MODEL/HARDWARE/MANUFACTURER` 含 windows/wsa/subsystem for android，或 ABI 纯 x86 系 | 中 | 与通用模拟器检查重叠 |
| 应用内虚拟机 / 沙箱 | `Context.dataDir` 片段 + `/proc/self/maps` + 8 个已知包名 | 中 | 容器可改名；看不到容器本身 |
| 多开 / 分身 | 同上（并行集） | 弱 | 改名即躲过；多开本身中性 |
| 代理 / VPN | `System.getProperty("http.proxyHost")` + `NetworkInterface` 名（tun/tap/ppp/wg…） | 弱 | 不联网；企业网络也会命中 |
| 录音占用 | `AudioManager.getActiveRecordingConfigurations()` | 中 | Android 10+ 多数返回空 → 显示"无法确认" |
| 注入 / Hook 痕迹 | `/proc/self/maps` 扫描 frida/xposed/lsposed/substrate/magisk/riru/zygisk/virtualapp/vmos 等 token | 强 | **弱化版**：只看模块名，无法校验函数入口 |
| Frida 落地痕迹 | 6 条路径 + maps 命中 | 强 | 可内存加载绕过 |
| Magisk Delta 痕迹 | `/cache/.disable_magisk`、`/cache/magisk.log`、`/dev/.magisk.unblock`、`/init.magisk.rc`、`/dev/.lsposed` | 中 | 新版 Magisk 会隐藏这些路径 |

> 参考：`docs/CASE-STUDY-CHAOXING-EXAM.md`（学习通监考 APK 的取证与取舍分析）

---

## 12. 权限与隐私边界

| 项 | 内容 |
| --- | --- |
| 唯一系统权限 | `android.permission.DETECT_SCREEN_CAPTURE`（Android 14+ 截图事件检测，install-time） |
| 包可见性 | Manifest 中 `<queries>` 逐个声明 **52 个具体包名**（RootBeer 清单 + KernelSU / APatch），**不使用** `QUERY_ALL_PACKAGES` 权限 |
| 明确未申请 | `SYSTEM_ALERT_WINDOW`、`PACKAGE_USAGE_STATS`、`QUERY_ALL_PACKAGES`、无障碍、存储、相机、录音、**网络** |
| 数据落盘 | 仅 SharedPreferences（应用私有目录），最多 200 条事件；不联网、不上传、卸载即清除 |
| 不读的东西 | 剪切板内容（只用 `getPrimaryClipDescription`）、输入框文字内容（只判断通道与长度）、其他应用的数据 |

---

## 13. 已知局限（一览）

| 检测 | 核心局限 |
| --- | --- |
| 前台 / 焦点 | 焦点变化不能证明存在悬浮窗（弹窗、输入法、分屏都会引起） |
| 触摸遮挡 | 事件级结论；无触摸即无结论；无法指认遮挡来源；API 29 才有部分遮挡标志 |
| 截图事件 | 仅 Android 14+；仅硬件按键组合；不覆盖 ADB/测试命令；无图片 |
| 屏幕共享 | 录制回调仅 Android 15+；显示设备线索会漏报（私有虚拟显示）与误报（系统常驻虚拟显示）；无「谁在录制」 |
| 输入法 | 查不到「当前服务本输入框的 IME」；**无法检测是否记录键入内容** |
| 剪切板 | 只能看到「变了」，看不到谁写的；**无法检测谁读过**；非焦点时连类型都读不到 |
| 输入来源 | 输入法自带剪贴板与人工键入**无法区分**；自动填充只能标「来源未知」 |
| Root | root 可被隐藏（DenyList/Zygisk/随机包名/自定义内核）；root ≠ 恶意 |
| 虚拟化 | 定制镜像、属性重写、隐蔽虚拟化都能让检查失效；「未检测到」≠ 物理机 |
| 通用 | 所有检测都是**尽力而为**；「未检测到」一律为灰色未知，不显示为绿色安全 |

---

## 14. 自己动手验证（只读命令）

```powershell
# ---- 物理设备（USB 调试已开）----
adb shell getprop ro.product.model ro.product.hardware ro.build.fingerprint
adb shell cat /proc/cpuinfo | findstr /i hypervisor      # 命中 = 运行在虚拟机中
adb shell cat /proc/version
adb shell ls /dev/qemu_pipe /init.goldfish.rc            # 模拟器专有路径
adb shell getprop ro.boot.verifiedbootstate               # green/yellow/orange/red
adb shell getprop ro.boot.flash.locked                    # 1 锁定 / 0 解锁
adb shell cat /proc/cmdline                               # androidboot.* 参数原文
adb shell dumpsys sensorservice | findstr /i vendor        # 传感器厂商
adb shell getprop ro.product.cpu.abilist                  # 含 arm64 属正常

# ---- WSA（默认端口 58526）----
adb connect 127.0.0.1:58526
adb shell cat /proc/cpuinfo | findstr /i hypervisor
adb shell getprop ro.product.cpu.abilist
adb shell getprop ro.product.model
```

对照 APP 内「设备完整性」页的每项证据，即可确认检测逻辑与设备实际状态一致。

---

## 15. 代码位置索引

| 主题 | 文件 |
| --- | --- |
| 状态模型 / 评估器 | `core/StatusEvaluator.kt`、`core/MonitorState.kt`、`core/RiskLevel.kt`、`core/RiskConfig.kt` |
| 警告文案 | `core/WarningFactory.kt` |
| 事件与去重 | `core/EventCategory.kt`、`core/EventLogPolicy.kt`、`state/EventStore.kt` |
| 前台 / 焦点 | `monitor/ForegroundMonitor.kt`、`ui/BaseMonitoredActivity.kt` |
| 触摸遮挡 | `monitor/TouchObscurationAnalyzer.kt`、`ui/SensitiveActionButton.kt` |
| 截图防护 / 截图事件 | `monitor/ScreenshotGuard.kt`、`monitor/ScreenCaptureMonitor.kt` |
| 屏幕共享 | `monitor/ScreenRecordingMonitor.kt`、`monitor/ScreenShareMonitor.kt` |
| 输入法 | `monitor/InputMethodMonitor.kt` |
| 剪切板 | `monitor/ClipboardMonitor.kt` |
| 输入来源 | `ui/PasteAwareEditText.kt`、`core/InputOrigin.kt` |
| Root / Bootloader | `monitor/RootDetector.kt`、`monitor/BootloaderProbe.kt`、`core/RootDetection.kt`、`core/BootloaderState.kt` |
| 虚拟化环境 | `monitor/EnvironmentDetector.kt`、`core/EnvironmentDetection.kt` |
| 能力声明 | `core/Capability.kt` |
| 状态仓库 / 警告生命周期 | `state/MonitorRepository.kt` |
| 界面 | `ui/MainActivity.kt`、`ui/TouchProbeActivity.kt`、`ui/PrivacyMonitorActivity.kt`、`ui/RootCheckActivity.kt`、`ui/ProtectedContentActivity.kt`、`ui/EventHistoryActivity.kt`、`ui/CapabilitiesActivity.kt` |
| 单元测试 | `app/src/test/java/com/dsh/secmonitor/` |
