// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.compose.compiler)
}

android {
    namespace = "org.ruleproxy"
    compileSdk {
        version = release(ProjectConfig.TARGET_SDK) { minorApiLevel = ProjectConfig.TARGET_SDK_MINOR }
    }
    ndkVersion = ProjectConfig.NDK_VERSION
    buildToolsVersion = ProjectConfig.BUILD_TOOLS_VERSION
    compileOptions {
        sourceCompatibility = JavaVersion.toVersion(ProjectConfig.JVM_VERSION)
        targetCompatibility = JavaVersion.toVersion(ProjectConfig.JVM_VERSION)
    }
    defaultConfig {
        applicationId = "org.ruleproxy.android"
        minSdk = ProjectConfig.MIN_SDK
        targetSdk = ProjectConfig.TARGET_SDK
        versionCode = 510
        versionName = "0.5.10"
        ndk { abiFilters += ProjectConfig.SUPPORTED_ANDROID_ABIS }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            buildConfigField("boolean", "FIXTURE", providers.gradleProperty("fixture").orElse("false").get())
        }
        release { isMinifyEnabled = false }
    }
    sourceSets {
        getByName("main") {
            jniLibs.srcDir("build/generated/runtime/jni")
            assets.srcDir("build/generated/runtime/assets")
        }
        getByName("test").resources.srcDir("../../sync")
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols += "**/libmihomo.so"
        }
        resources.excludes += setOf("META-INF/versions/**", "META-INF/LICENSE*", "META-INF/NOTICE*")
    }
}

dependencies {
    implementation(project(":asteriskd"))
    implementation(project(":hevtun"))
    implementation(libs.androidx.activity.compose)
    implementation(libs.compose.ui)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(libs.snakeyaml.engine) { exclude(group = "org.junit.jupiter") }
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20250517")
}

// Restore exactly the native test inputs that belong to the cached Debug unit test result.
val inputsDir = layout.buildDirectory.dir("ci-inputs")
tasks.withType<org.gradle.api.tasks.testing.Test>().matching { it.name == "testDebugUnitTest" }.configureEach {
    outputs.dir(inputsDir)
    systemProperty("ruleproxy.ciInputs", inputsDir.get().asFile.absolutePath)
}
