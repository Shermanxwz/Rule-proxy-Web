// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0

plugins {
    alias(libs.plugins.android.library)
}

val generatedJniLibsDir: Provider<Directory> = layout.buildDirectory.dir("generated/jniLibs")
val asteriskdSubmoduleDir = layout.projectDirectory.dir("src/main/native")

android {
    namespace = "asteriskd"
    buildToolsVersion = ProjectConfig.BUILD_TOOLS_VERSION
    compileSdk = ProjectConfig.TARGET_SDK
    ndkVersion = ProjectConfig.NDK_VERSION

    defaultConfig {
        minSdk = ProjectConfig.MIN_SDK
        ndk {
            abiFilters += ProjectConfig.SUPPORTED_ANDROID_ABIS
        }
    }

    androidComponents {
        onVariants { variant ->
            variant.sources.jniLibs?.addStaticSourceDirectory("build/generated/jniLibs")
        }
    }

    lint {
        disable += "ChromeOsAbiSupport"
    }
}

val buildAsteriskd = tasks.register<BuildAsteriskdTask>("buildAsteriskd") {
    sourceDirectory.set(asteriskdSubmoduleDir)
    policyPatch.set(layout.projectDirectory.file("scoped-dns.patch"))
    outputDirectory.set(generatedJniLibsDir)
    minSdk.set(ProjectConfig.MIN_SDK)
    ndkVersion.set(ProjectConfig.NDK_VERSION)
    ndkDirectory.set(androidComponents.sdkComponents.ndkDirectory)
    targetAbis.set(ProjectConfig.SUPPORTED_ANDROID_ABIS)
}

tasks.named("preBuild") {
    dependsOn(buildAsteriskd)
}
