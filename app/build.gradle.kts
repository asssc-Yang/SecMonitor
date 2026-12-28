plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// ---------------------------------------------------------------------------
// 可选的应用身份覆盖（构建期生效）
//
// 项目根目录存在 identity.properties 时，用它覆盖默认包名，例如：
//     applicationId=com.dsh.secmonitor.k7f2m9
//     （或只写 applicationIdSuffix=k7f2m9）
// 该文件由 tools/rotate-identity.ps1 生成，并被 .gitignore 忽略；
// 删除该文件即恢复默认包名 com.dsh.secmonitor。
// ---------------------------------------------------------------------------
val identityFile = rootProject.file("identity.properties")
// 用简单解析代替 java.util.Properties：Kotlin DSL 里 "java" 会被解析成 JavaPluginExtension 扩展，
// 而不是 java.* 包名，容易踩坑。
val identityEntries: Map<String, String> = if (identityFile.exists()) {
    identityFile.readLines()
        .map { it.trim() }
        .filter { it.isNotEmpty() && !it.startsWith("#") }
        .mapNotNull { line ->
            val index = line.indexOf('=')
            if (index <= 0) null else line.substring(0, index).trim() to line.substring(index + 1).trim()
        }
        .toMap()
} else {
    emptyMap()
}
val customApplicationId: String = identityEntries["applicationId"]?.trim().orEmpty()
val identitySuffix: String = identityEntries["applicationIdSuffix"]?.trim().orEmpty()

android {
    namespace = "com.dsh.secmonitor"
    compileSdk = 34

    defaultConfig {
        applicationId = customApplicationId.ifEmpty { "com.dsh.secmonitor" }
        minSdk = 24
        targetSdk = 34
        versionCode = 9
        versionName = "1.8.0"

        // 仅使用后缀覆盖时，追加到默认包名后面
        if (customApplicationId.isEmpty() && identitySuffix.isNotEmpty()) {
            applicationIdSuffix = "." + identitySuffix.trimStart('.')
        }
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables { useSupportLibrary = true }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        debug {
            isMinifyEnabled = false
        }
    }

    buildFeatures {
        viewBinding = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }

    packaging {
        resources.excludes += setOf("META-INF/*.kotlin_module")
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("androidx.activity:activity-ktx:1.9.1")
    implementation("com.google.android.material:material:1.12.0")

    // Root 检测：RootBeer（Apache-2.0）。
    // 未使用 QUERY_ALL_PACKAGES 权限，改为在 Manifest 中声明 <queries> 具体包名。
    implementation("com.scottyab:rootbeer-lib:0.1.2")

    testImplementation("junit:junit:4.13.2")

    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:rules:1.6.1")
}
