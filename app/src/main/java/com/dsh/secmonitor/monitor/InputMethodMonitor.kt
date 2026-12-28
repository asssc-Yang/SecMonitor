package com.dsh.secmonitor.monitor

import android.content.Context
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.inputmethod.InputMethodInfo
import android.view.inputmethod.InputMethodManager
import com.dsh.secmonitor.core.ImeSnapshot
import com.dsh.secmonitor.core.ImeVisibility

/**
 * 输入法（IME）检测。
 *
 * 使用的全部是公开 API，无需任何权限：
 * - Settings.Secure.DEFAULT_INPUT_METHOD：读取当前默认输入法（读取系统设置无需权限）；
 * - InputMethodManager.getEnabledInputMethodList() / getInputMethodList()：读取已启用/已安装的输入法；
 * - InputMethodManager.getCurrentInputMethodSubtype()：读取当前输入法子类型（语言）；
 * - ContentObserver 监听默认输入法变化（可即时发现输入法被切换）。
 *
 * 能力边界（在界面上如实标注）：
 * - 无法查询「当前正在服务某个输入框的输入法」：Android 11 起系统支持按应用分别选择输入法，
 *   普通应用无法可靠查询该信息，因此这里只能显示系统默认输入法；
 * - 无法检测输入法是否在记录、上传或分析键入内容——这在系统设计上对普通应用不可见；
 * - Android 11 及以上，若系统按包可见性过滤，输入法列表可能不完整。
 */
class InputMethodMonitor(private val context: Context) {

    private var observer: ContentObserver? = null
    private var onChange: ((ImeSnapshot) -> Unit)? = null

    /** 读取当前输入法状态快照（失败时返回可读性为 false 的灰色结果，不抛异常）。 */
    fun snapshot(visibility: ImeVisibility = ImeVisibility.UNKNOWN): ImeSnapshot {
        val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            ?: return ImeSnapshot(
                visibility = visibility,
                readable = false,
                note = "系统未提供 InputMethodManager，无法读取输入法信息。"
            )

        val defaultId = try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.DEFAULT_INPUT_METHOD)
        } catch (t: Throwable) {
            null
        }.orEmpty()

        val enabled: List<InputMethodInfo> = try {
            imm.enabledInputMethodList ?: emptyList()
        } catch (t: Throwable) {
            emptyList()
        }
        val all: List<InputMethodInfo> = try {
            imm.inputMethodList ?: emptyList()
        } catch (t: Throwable) {
            emptyList()
        }

        val defaultInfo = enabled.firstOrNull { it.id == defaultId } ?: all.firstOrNull { it.id == defaultId }
        val isSystemApp = defaultInfo?.let { isSystemApp(it) }
        val thirdParty = all.filter { isSystemApp(it) == false }.map { it.packageName }.distinct().sorted()

        val subtypeLabel: String? = try {
            val subtype = imm.currentInputMethodSubtype
            val appInfo = defaultInfo?.serviceInfo?.applicationInfo
            if (subtype == null || appInfo == null) {
                null
            } else {
                subtype.getDisplayName(context, defaultInfo.packageName, appInfo)?.toString()
            }
        } catch (t: Throwable) {
            null
        }

        val label = try {
            defaultInfo?.loadLabel(context.packageManager)?.toString()
        } catch (t: Throwable) {
            null
        }

        if (defaultId.isEmpty()) {
            return ImeSnapshot(
                enabledImeCount = enabled.size,
                thirdPartyImePackages = thirdParty,
                currentSubtypeLabel = subtypeLabel,
                visibility = visibility,
                readable = false,
                note = "系统未返回默认输入法信息（可能被系统策略限制）。"
            )
        }

        return ImeSnapshot(
            defaultImeId = defaultId,
            defaultImePackage = defaultInfo?.packageName ?: defaultId.substringBefore('/'),
            defaultImeLabel = label ?: defaultId,
            defaultImeIsSystem = isSystemApp,
            enabledImeCount = enabled.size,
            thirdPartyImePackages = thirdParty,
            currentSubtypeLabel = subtypeLabel,
            visibility = visibility,
            readable = true,
            note = if (enabled.isEmpty()) {
                "已读取到默认输入法，但输入法列表为空（Android 11 及以上可能受包可见性限制）。"
            } else {
                "已启用输入法 " + enabled.size + " 个。"
            }
        )
    }

    /** 监听默认输入法变化。 */
    fun register(onChanged: (ImeSnapshot) -> Unit) {
        this.onChange = onChanged
        if (observer != null) return
        val created = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                onChange?.invoke(snapshot())
            }
        }
        try {
            context.contentResolver.registerContentObserver(
                Settings.Secure.getUriFor(Settings.Secure.DEFAULT_INPUT_METHOD),
                false,
                created
            )
            observer = created
        } catch (t: Throwable) {
            observer = null
        }
    }

    fun unregister() {
        observer?.let {
            try {
                context.contentResolver.unregisterContentObserver(it)
            } catch (t: Throwable) {
                // 注销失败不影响功能，忽略
            }
        }
        observer = null
        onChange = null
    }

    private fun isSystemApp(info: InputMethodInfo): Boolean? {
        val applicationInfo = try {
            info.serviceInfo?.applicationInfo
        } catch (t: Throwable) {
            null
        } ?: return null
        val flags = applicationInfo.flags
        val system = flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0
        val updatedSystem = flags and android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0
        return system || updatedSystem
    }

    /** 供 UI 展示：把已启用输入法列表转为可读文本。 */
    fun enabledImeDescriptions(): List<String> {
        val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            ?: return emptyList()
        val list = try {
            imm.enabledInputMethodList ?: emptyList()
        } catch (t: Throwable) {
            return emptyList()
        }
        return list.map { info ->
            val label = try {
                info.loadLabel(context.packageManager)?.toString()
            } catch (t: Throwable) {
                null
            } ?: info.packageName
            val system = when (isSystemApp(info)) {
                true -> "系统预装"
                false -> "第三方"
                null -> "来源未知"
            }
            label + "（" + info.packageName + " · " + system + "）"
        }
    }
}
