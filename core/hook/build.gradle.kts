plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.ksp)
    alias(libs.plugins.hilt)
}

android {
    namespace = "com.nextvm.core.hook"
    compileSdk = 35
    ndkVersion = "27.1.12297006"

    defaultConfig {
        minSdk = 26

        // 只编 arm64-v8a（与 app 的 ndk.abiFilters 一致）：lib 的 CMake 默认编 4 个 ABI。
        // 需要别的 ABI 时：ABI_FILTERS=arm64-v8a,armeabi-v7a,x86_64
        ndk {
            abiFilters += (System.getenv("ABI_FILTERS") ?: "arm64-v8a")
                .split(",")
                .map { it.trim() }
                .filter { it.isNotEmpty() }
        }

        externalNativeBuild {
            cmake {
                cppFlags("-std=c++17", "-fvisibility=hidden")
                arguments("-DANDROID_STL=c++_static")
            }
        }
    }

    externalNativeBuild {
        cmake {
            path("src/main/cpp/CMakeLists.txt")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }

    testOptions {
        // android.util.Log / SystemProperties 等是 android.jar 里的 stub，
        // 不设这个开关，纯 JVM 单测碰到它们会抛 "Stub!"。
        // translatePath 现在会在 debug 下写 DebugTrace（内部走 Log），必须打开。
        unitTests.isReturnDefaultValues = true
        unitTests.all {
            it.testLogging { showStandardStreams = true }
            it.testLogging { exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
        }
    }
}

dependencies {
    implementation(project(":core:model"))
    implementation(project(":core:common"))

    implementation(libs.core.ktx)
    implementation(libs.timber)
    implementation(libs.hilt.android)
    ksp(libs.hilt.compiler)
    implementation(libs.coroutines.core)
    implementation(libs.coroutines.android)

    // 路径规则的纯 JVM 测试（translatePath / setupAppRedirections 不碰 JNI）
    testImplementation(libs.junit)
}
