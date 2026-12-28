package com.dsh.secmonitor.core

/**
 * 应用身份（安装数据）相关的纯逻辑。
 *
 * 重要事实（决定了本功能的形态）：
 * - **包名（applicationId）与签名在构建时就固化进了 APK**，运行中的进程无法修改自己的包名或签名；
 *   想换身份只能「重新构建 + 重新安装」。所以本功能做的是：
 *   在应用内**生成并校验**一个新的身份方案，给出可直接执行的构建/签名命令，
 *   真正的生效由构建脚本与 Gradle 完成（见 tools/rotate-identity.ps1 与 identity.properties）。
 * - 不同包名 = 不同应用，可以共存安装；签名不同则必须先卸载旧应用才能安装同名升级包。
 */
data class AppIdentitySnapshot(
    val packageName: String = "",
    val versionName: String = "",
    val versionCode: Long = 0L,
    val firstInstallTime: Long = 0L,
    val lastUpdateTime: Long = 0L,
    val uid: Int = 0,
    val sourceDir: String = "",
    val installer: String = "",
    val debuggable: Boolean = false,
    val targetSdk: Int = 0,
    /** 当前签名证书的 SHA-256 指纹（大写十六进制，按冒号分组前的纯 64 位串）。 */
    val signatureSha256: String = "",
    /** 是否存在签名轮换历史（APK Signature Scheme v3）。 */
    val hasSigningHistory: Boolean = false,
    val hasMultipleSigners: Boolean = false,
    val readable: Boolean = false,
    val note: String = ""
)

/** 应用内生成的「身份轮换方案」（不是已生效的身份，需要重新构建才会生效）。 */
data class IdentityPlan(
    val packageName: String = "",
    val basePackage: String = "",
    val suffix: String = "",
    val keyAlias: String = "",
    val keyPassword: String = "",
    val keystoreFile: String = "",
    val generatedAt: Long = 0L,
    val appliedToBuild: Boolean = false
) {
    val isEmpty: Boolean get() = packageName.isEmpty()
}

/**
 * 身份方案生成器（纯函数，可单元测试）。
 *
 * 随机后缀只使用 **小写字母 + 数字**，避免出现大小写混淆；长度默认 6，可自定义。
 */
object IdentityGenerator {

    const val DEFAULT_SUFFIX_LENGTH = 6
    const val DEFAULT_BASE_PACKAGE = "com.dsh.secmonitor"

    /** 后缀首字符只取字母：applicationId 的每一段都必须是合法 Java 标识符，不能以数字开头。 */
    private const val SUFFIX_LETTERS = "abcdefghijklmnopqrstuvwxyz"
    private const val SUFFIX_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789"
    private const val PASSWORD_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

    /** 生成随机后缀，例如 k7f2m9。 */
    fun randomSuffix(random: kotlin.random.Random, length: Int = DEFAULT_SUFFIX_LENGTH): String {
        val size = length.coerceIn(4, 24)
        val builder = StringBuilder(size)
        // 首字符固定取字母，保证生成的包名是合法的 applicationId
        builder.append(SUFFIX_LETTERS[random.nextInt(SUFFIX_LETTERS.length)])
        repeat(size - 1) {
            builder.append(SUFFIX_CHARS[random.nextInt(SUFFIX_CHARS.length)])
        }
        return builder.toString()
    }

    /** 生成随机包名：基础包名 + 随机后缀。 */
    fun randomPackageName(
        random: kotlin.random.Random,
        basePackage: String = DEFAULT_BASE_PACKAGE,
        suffixLength: Int = DEFAULT_SUFFIX_LENGTH
    ): String {
        val base = basePackage.trim().trimEnd('.')
        return if (base.isEmpty()) randomSuffix(random, suffixLength) else base + "." + randomSuffix(random, suffixLength)
    }

    /** 生成随机 keystore 别名。 */
    fun randomAlias(random: kotlin.random.Random): String = "id" + randomSuffix(random, 8)

    /** 生成随机口令（去掉易混淆字符）。 */
    fun randomPassword(random: kotlin.random.Random, length: Int = 20): String {
        val size = length.coerceIn(12, 40)
        val builder = StringBuilder(size)
        repeat(size) {
            builder.append(PASSWORD_CHARS[random.nextInt(PASSWORD_CHARS.length)])
        }
        return builder.toString()
    }

    /**
     * 校验自定义包名。
     *
     * 规则（与 Android 的要求保持一致的最小集合）：
     * - 至少两段（必须有点）；
     * - 每段只能包含字母、数字、下划线，且**必须以字母开头**；
     * - 不能以点开头或结尾，不能有连续的点；
     * - 总长度不超过 100。
     */
    fun validatePackageName(candidate: String): ValidationResult {
        val name = candidate.trim()
        if (name.isEmpty()) return ValidationResult(false, "包名不能为空。")
        if (name.length > 100) return ValidationResult(false, "包名过长（上限 100 个字符）。")
        if (name.startsWith(".") || name.endsWith(".")) return ValidationResult(false, "包名不能以点开头或结尾。")
        if (name.contains("..")) return ValidationResult(false, "包名不能包含连续的点。")
        val segments = name.split(".")
        if (segments.size < 2) return ValidationResult(false, "包名至少要分成两段，例如 com.example.app。")
        segments.forEach { segment ->
            if (segment.isEmpty()) return ValidationResult(false, "包名中存在空段。")
            val first = segment[0]
            if (!first.isLetter()) return ValidationResult(false, "每一段都必须以字母开头（问题段：" + segment + "）。")
            segment.forEach { ch ->
                if (!(ch.isLetterOrDigit() || ch == '_')) {
                    return ValidationResult(false, "只能包含字母、数字和下划线（问题段：" + segment + "）。")
                }
            }
        }
        if (segments.first() in RESERVED_TOP_LEVEL) {
            return ValidationResult(false, "不建议以 " + segments.first() + " 作为第一段（Android 保留/易冲突）。")
        }
        return ValidationResult(true, "包名格式合法。")
    }

    private val RESERVED_TOP_LEVEL = setOf("java", "javax", "kotlin")

    data class ValidationResult(val valid: Boolean, val message: String)
}
