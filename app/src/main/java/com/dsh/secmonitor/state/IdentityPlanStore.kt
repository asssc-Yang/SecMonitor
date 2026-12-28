package com.dsh.secmonitor.state

import android.content.Context
import com.dsh.secmonitor.core.IdentityPlan

/**
 * 保存「应用内生成的身份轮换方案」。
 *
 * 注意：这只是一份**方案**，它不会也不能改变正在运行的进程的包名/签名；
 * 真正生效需要按方案重新构建并安装（Gradle 读取项目根目录的 identity.properties）。
 */
class IdentityPlanStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun load(): IdentityPlan = IdentityPlan(
        packageName = prefs.getString(KEY_PACKAGE_NAME, "").orEmpty(),
        basePackage = prefs.getString(KEY_BASE_PACKAGE, "").orEmpty(),
        suffix = prefs.getString(KEY_SUFFIX, "").orEmpty(),
        keyAlias = prefs.getString(KEY_ALIAS, "").orEmpty(),
        keyPassword = prefs.getString(KEY_PASSWORD, "").orEmpty(),
        keystoreFile = prefs.getString(KEY_KEYSTORE, "").orEmpty(),
        generatedAt = prefs.getLong(KEY_GENERATED_AT, 0L),
        appliedToBuild = prefs.getBoolean(KEY_APPLIED, false)
    )

    fun save(plan: IdentityPlan) {
        prefs.edit()
            .putString(KEY_PACKAGE_NAME, plan.packageName)
            .putString(KEY_BASE_PACKAGE, plan.basePackage)
            .putString(KEY_SUFFIX, plan.suffix)
            .putString(KEY_ALIAS, plan.keyAlias)
            .putString(KEY_PASSWORD, plan.keyPassword)
            .putString(KEY_KEYSTORE, plan.keystoreFile)
            .putLong(KEY_GENERATED_AT, plan.generatedAt)
            .putBoolean(KEY_APPLIED, plan.appliedToBuild)
            .apply()
    }

    fun clear() {
        prefs.edit().clear().apply()
    }

    private companion object {
        const val PREFS_NAME = "secmonitor_identity_plan"
        const val KEY_PACKAGE_NAME = "package_name"
        const val KEY_BASE_PACKAGE = "base_package"
        const val KEY_SUFFIX = "suffix"
        const val KEY_ALIAS = "key_alias"
        const val KEY_PASSWORD = "key_password"
        const val KEY_KEYSTORE = "keystore"
        const val KEY_GENERATED_AT = "generated_at"
        const val KEY_APPLIED = "applied"
    }
}
