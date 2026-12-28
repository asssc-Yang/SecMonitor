package com.dsh.secmonitor.core

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** 时间显示工具：统一事件时间格式，避免各页面自行格式化造成不一致。 */
object TimeFormat {

    private val timeOnly = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
    private val full = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault())
    private val shortFull = SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault())

    /** 仅时分秒，例如 14:03:21 */
    fun time(timestamp: Long): String = if (timestamp <= 0L) "--:--:--" else timeOnly.format(Date(timestamp))

    /** 完整时间，例如 2025-01-01 14:03:21 */
    fun full(timestamp: Long): String = if (timestamp <= 0L) "—" else full.format(Date(timestamp))

    /** 列表用短时间，例如 01-01 14:03:21 */
    fun short(timestamp: Long): String = if (timestamp <= 0L) "—" else shortFull.format(Date(timestamp))
}
