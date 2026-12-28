package com.dsh.secmonitor.core

/** 检测能力状态。 */
enum class CapabilityStatus(val label: String, val level: RiskLevel) {
    /** 官方公开 API 可用。 */
    SUPPORTED("可用", RiskLevel.NORMAL),

    /** 可用但存在明确限制，结论需要谨慎解读。 */
    LIMITED("部分可用", RiskLevel.NOTICE),

    /** 普通应用权限下无法实现（需要高权限 / 特殊权限）。 */
    RESTRICTED("受限（普通应用不可用）", RiskLevel.UNKNOWN),

    /** 当前系统版本不支持该 API。 */
    UNSUPPORTED("不支持", RiskLevel.UNKNOWN)
}

/** 一项检测能力的描述。 */
data class CapabilityInfo(
    val id: String,
    val title: String,
    val status: CapabilityStatus,
    val apiNote: String,
    val description: String
)

/**
 * 检测能力判定。纯函数（仅依赖 API Level），便于单元测试与在不同系统版本上验证。
 */
object CapabilityDetector {

    const val ID_FOREGROUND = "foreground_state"
    const val ID_FOCUS = "window_focus"
    const val ID_TOUCH_FULL = "touch_obscured_flag"
    const val ID_TOUCH_PARTIAL = "touch_partially_obscured_flag"
    const val ID_SECURE = "screenshot_guard"
    const val ID_CAPTURE_CALLBACK = "screen_capture_callback"
    const val ID_SCREEN_RECORDING = "screen_recording_detection"
    const val ID_OVERLAY_ENUM = "overlay_enumeration"
    const val ID_TAPJACKING = "system_tapjacking_protection"
    const val ID_SCREEN_MIRROR = "screen_mirror_display"
    const val ID_IME_IDENTITY = "ime_identity"
    const val ID_CLIPBOARD = "clipboard_change"
    const val ID_INPUT_ORIGIN = "input_origin"
    const val ID_ROOT_DETECTION = "root_detection"
    const val ID_VM_DETECTION = "vm_detection"
    const val ID_ACCESSIBILITY_DETECT = "accessibility_detect"
    const val ID_WINDOW_MODE = "window_mode"
    const val ID_SESSION_STATS = "session_stats"

    fun detect(sdkInt: Int): List<CapabilityInfo> {
        val partialSupported = sdkInt >= ANDROID_Q
        val captureSupported = sdkInt >= ANDROID_U
        return listOf(
            CapabilityInfo(
                id = ID_FOREGROUND,
                title = "自身应用前台状态检测",
                status = CapabilityStatus.SUPPORTED,
                apiNote = "Activity 生命周期回调（API 14+），无需任何权限",
                description = "通过 Application.registerActivityLifecycleCallbacks 判断本应用是否处于前台可见状态。仅能判断本应用自身，不能判断其他应用。"
            ),
            CapabilityInfo(
                id = ID_FOCUS,
                title = "窗口焦点变化检测",
                status = CapabilityStatus.LIMITED,
                apiNote = "Activity.onWindowFocusChanged（API 1+），无需权限",
                description = "焦点丢失只能说明「当前窗口不再拥有焦点」，系统弹窗、输入法、多窗口/分屏、切换应用都会导致焦点变化，不能据此判定存在悬浮窗。"
            ),
            CapabilityInfo(
                id = ID_TOUCH_FULL,
                title = "触摸完全遮挡标志检测",
                status = CapabilityStatus.SUPPORTED,
                apiNote = "MotionEvent.FLAG_WINDOW_IS_OBSCURED + View.setFilterTouchesWhenObscured(true)",
                description = "仅在触摸事件发生时由系统附带标志。Android 12（API 31）及以上系统默认拦截来自不可信覆盖层的点击，因此该标志出现的频率会明显下降。"
            ),
            CapabilityInfo(
                id = ID_TOUCH_PARTIAL,
                title = "触摸部分遮挡标志检测",
                status = if (partialSupported) CapabilityStatus.LIMITED else CapabilityStatus.UNSUPPORTED,
                apiNote = if (partialSupported) "MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED（API 29+）" else "需要 Android 10（API 29）及以上",
                description = if (partialSupported) {
                    "系统对部分遮挡没有默认防护，需要在收到该标志时自行忽略这次触摸。该标志同样只在触摸事件中报告。"
                } else {
                    "当前系统版本不提供部分遮挡标志，只能检测完全遮挡标志。"
                }
            ),
            CapabilityInfo(
                id = ID_SECURE,
                title = "截图防护（FLAG_SECURE）",
                status = CapabilityStatus.LIMITED,
                apiNote = "WindowManager.LayoutParams.FLAG_SECURE（API 1+），无需权限",
                description = "可阻止系统截图、录屏以及最近任务列表中的内容预览；不能阻止外部相机拍摄屏幕，也不能保证阻止所有截图途径（例如部分定制系统或已获取高权限的设备）。"
            ),
            CapabilityInfo(
                id = ID_CAPTURE_CALLBACK,
                title = "系统截图事件检测",
                status = if (captureSupported) CapabilityStatus.LIMITED else CapabilityStatus.UNSUPPORTED,
                apiNote = if (captureSupported) {
                    "android.permission.DETECT_SCREEN_CAPTURE + Activity.ScreenCaptureCallback（API 34+）"
                } else {
                    "需要 Android 14（API 34）及以上，当前 API Level $sdkInt"
                },
                description = if (captureSupported) {
                    "官方 API 只在用户通过特定硬件按键组合截图时回调，且不提供截图内容；ADB / 测试命令 / 仪器测试触发的截图不会回调。开启 FLAG_SECURE 后，不能假定每次截图尝试都一定触发回调。"
                } else {
                    "当前系统版本不支持官方截图事件检测 API，界面显示为灰色「不支持」，不会用模拟结果代替真实检测。"
                }
            ),
            CapabilityInfo(
                id = ID_SCREEN_RECORDING,
                title = "屏幕录制 / 共享状态检测",
                status = if (sdkInt >= ANDROID_15) CapabilityStatus.SUPPORTED else CapabilityStatus.UNSUPPORTED,
                apiNote = if (sdkInt >= ANDROID_15) {
                    "WindowManager.addScreenRecordingCallback（Android 15 / API 35+，公开 API，无需权限）"
                } else {
                    "需要 Android 15（API 35）及以上，当前 API Level " + sdkInt
                },
                description = if (sdkInt >= ANDROID_15) {
                    "系统会在本应用所在屏幕被录制或共享时回调，本应用据此显示红色提示。系统不提供「是哪个应用在录制」；" +
                        "未上报也不等于绝对没有被共享（例如外部相机拍摄屏幕无法被检测）。"
                } else {
                    "当前系统不提供录制状态回调，界面显示为灰色「不支持」，不会用模拟结果冒充真实检测。" +
                        "此时只能依赖「额外显示设备」这一间接线索，且该线索同样不完整。"
                }
            ),
            CapabilityInfo(
                id = ID_OVERLAY_ENUM,
                title = "其他应用悬浮窗枚举",
                status = CapabilityStatus.RESTRICTED,
                apiNote = "需要 SYSTEM_ALERT_WINDOW / PACKAGE_USAGE_STATS / 无障碍等特殊能力",
                description = "普通应用无法持续、完整地枚举其他应用的悬浮窗。本项目不申请上述权限，因此界面中「是否存在悬浮窗」始终显示为灰色「无法确认」，而不是绿色「安全」。"
            ),
            CapabilityInfo(
                id = ID_TAPJACKING,
                title = "系统级防点击劫持默认防护",
                status = if (sdkInt >= ANDROID_S) CapabilityStatus.SUPPORTED else CapabilityStatus.LIMITED,
                apiNote = if (sdkInt >= ANDROID_S) "Android 12（API 31）及以上默认拦截不可信覆盖层的点击" else "Android 12 以下无默认防护",
                description = if (sdkInt >= ANDROID_S) {
                    "系统会拦截来自其他 UID 且不可信覆盖层的触摸；但对系统弹窗（SAW）与窗口动画，仅拦截不透明度 >= 0.8 的覆盖层，因此仍存在绕过可能。"
                } else {
                    "当前系统未提供默认防点击劫持能力，完全依赖应用自身调用 setFilterTouchesWhenObscured(true) 进行防护。"
                }
            ),
            CapabilityInfo(
                id = ID_SCREEN_MIRROR,
                title = "投屏 / 外接显示线索",
                status = CapabilityStatus.LIMITED,
                apiNote = "DisplayManager.getDisplays + DisplayListener（API 17+），无需权限",
                description = "可以列出系统向普通应用公开的显示设备，并在设备增减时立即刷新。" +
                    "无线投屏与外接显示通常会新增显示设备，但部分系统的投屏使用私有虚拟显示，本应用看不到；" +
                    "反过来，部分系统会常驻一个虚拟显示，因此「看到额外显示设备」也不能直接判定为投屏。"
            ),
            CapabilityInfo(
                id = ID_IME_IDENTITY,
                title = "输入法身份与可见性检测",
                status = CapabilityStatus.LIMITED,
                apiNote = "Settings.Secure.DEFAULT_INPUT_METHOD + InputMethodManager + WindowInsets，均无需权限",
                description = "可以读取系统默认输入法、已启用输入法列表、输入法子类型，以及输入法面板是否显示，并能监听默认输入法被切换。" +
                    "但无法查询「正在服务某个输入框的输入法」（Android 11 起支持按应用选择输入法），" +
                    "更无法检测输入法是否在记录或上传键入内容——这在系统设计上对普通应用不可见。"
            ),
            CapabilityInfo(
                id = ID_CLIPBOARD,
                title = "剪切板变化检测",
                status = CapabilityStatus.LIMITED,
                apiNote = "ClipboardManager.addPrimaryClipChangedListener + getPrimaryClipDescription，无需权限",
                description = "可以检测剪切板内容发生变化，并读取内容类型与「是否被标记为敏感」。" +
                    "Android 10 及以上，应用不处于焦点时系统会限制剪切板读取，此时只能知道「发生了变化」；" +
                    "普通应用无法得知是哪个应用写入，更无法检测有谁读取过剪切板。本应用从不读取剪切板内容。"
            ),
            CapabilityInfo(
                id = ID_INPUT_ORIGIN,
                title = "输入来源检测（键入 / 粘贴）",
                status = CapabilityStatus.LIMITED,
                apiNote = "InputConnectionWrapper + TextView.onTextContextMenuItem（API 3+），无需权限",
                description = "利用「键入走输入法通道、粘贴走 TextView 直接改写」这一差异，可以区分系统粘贴操作与输入法输入。" +
                    "但输入法自带的剪贴板、常用语、联想词同样走输入法通道，与人工键入无法区分；" +
                    "自动填充、拖拽、无障碍服务等其它写入途径只能标注为「来源未知」。本检测只针对本应用自己的输入框。"
            ),
            CapabilityInfo(
                id = ID_ROOT_DETECTION,
                title = "Root / 系统完整性检测（含可选增强模式）",
                status = CapabilityStatus.LIMITED,
                apiNote = "标准模式：RootBeer 0.1.2 + 硬件 Key Attestation + SELinux + /proc/self/maps + /proc/self/mounts + getprop + Bootloader + Hook/Frida/TracerPid（零运行时权限）；增强模式：可选主动 su 探测与受限目录核查",
                description = "默认标准模式不申请任何运行时权限，覆盖 Bootloader、TEE 硬件密钥证明、SELinux、系统安全属性明细、内存映射注入（Frida/Xposed/LSPosed/Zygisk/Riru）、异常挂载（Magisk/OverlayFS）、su/PATH 路径扫描、现代 Root/Hook 包名及 TracerPid 等检查。" +
                    "手动开启增强模式并显式允许后，还可主动验证 su 提权与模块目录。" +
                    "但 root 仍可被底层内核隐藏，因此「未检测到」始终显示为灰色未知，绝不等于「未被 root」。"
            ),
            CapabilityInfo(
                id = ID_VM_DETECTION,
                title = "虚拟化环境（虚拟机 / 模拟器 / 多开容器）检测",
                status = CapabilityStatus.LIMITED,
                apiNote = "标准模式：Build + 专有路径 + getprop + /proc & /sys DMI + EGL GPU + MediaCodec + 传感器 + 输入设备 + 电池 + 多开容器（零运行时权限）；增强模式：按需授权 READ_PHONE_STATE / ACCESS_FINE_LOCATION / BLUETOOTH_CONNECT 与动态传感器采样",
                description = "默认标准模式无需任何运行时权限，即可从固件标识、QEMU/模拟器路径、系统属性与转译层、内核 /proc 与 DMI、OpenGL 渲染器、硬件编解码器、传感器、输入设备、电池及多开容器路径等多层交叉检测。" +
                    "开启增强模式并由用户按需授权后，可补充检测模拟电话/SIM、虚拟 Wi-Fi SSID、基站与模拟定位、蓝牙适配器及传感器实时抖动。" +
                    "「未检测到」同样只显示为灰色未知，处于虚拟机中本身不是攻击。"
            ),
            CapabilityInfo(
                id = ID_ACCESSIBILITY_DETECT,
                title = "无障碍服务检测",
                status = CapabilityStatus.LIMITED,
                apiNote = "AccessibilityManager.getEnabledAccessibilityServiceList + Settings.Secure 交叉核验（无需权限）",
                description = "可以列出当前已启用的无障碍服务。无障碍服务在设计上可以读取屏幕内容、模拟点击与输入，本应用无法限制其行为；" +
                    "只能看到「哪些已启用」，看不到它们在做什么，Android 13+ 起也无法查询「是否正在运行」。"
            ),
            CapabilityInfo(
                id = ID_WINDOW_MODE,
                title = "多窗口 / 画中画检测",
                status = CapabilityStatus.SUPPORTED,
                apiNote = "Activity.isInMultiWindowMode / isInPictureInPictureMode + 对应回调（无需权限）",
                description = "可以实时得知当前是否处于多窗口/分屏或画中画，并在模式切换时立即更新界面。这是中性状态事实，不代表异常。"
            ),
            CapabilityInfo(
                id = ID_SESSION_STATS,
                title = "会话离屏统计",
                status = CapabilityStatus.SUPPORTED,
                apiNote = "复用 Activity 生命周期与焦点回调（无需权限）",
                description = "统计本次会话内应用离开前台的次数、累计离屏时长与最近一次离开/返回时间。" +
                    "只在本机保存、不上传、不与会话外数据比对，也不据此做任何违规判断。"
            )
        )
    }

    private const val ANDROID_Q = 29
    private const val ANDROID_S = 31
    private const val ANDROID_U = 34
    private const val ANDROID_15 = 35
}
