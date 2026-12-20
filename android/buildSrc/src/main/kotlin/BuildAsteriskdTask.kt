// Copyright 2026, AsteriskMETA contributors
// SPDX-License-Identifier: GPL-3.0

import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.FileSystemOperations
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import java.io.File
import javax.inject.Inject

abstract class BuildAsteriskdTask : DefaultTask() {
    @get:Inject
    abstract val execOperations: ExecOperations

    @get:Inject
    abstract val files: FileSystemOperations

    @get:InputFile
    abstract val policyPatch: RegularFileProperty

    @get:InputDirectory
    abstract val sourceDirectory: DirectoryProperty

    @get:OutputDirectory
    abstract val outputDirectory: DirectoryProperty

    @get:Input
    abstract val minSdk: Property<Int>

    @get:Input
    abstract val ndkVersion: Property<String>

    @get:Internal
    abstract val ndkDirectory: DirectoryProperty

    @get:Input
    abstract val targetAbis: ListProperty<String>

    init {
        group = "resources"
        description = "Build the native asteriskd helper."
    }

    @TaskAction
    fun build() {
        // Patch a clean build-local copy, never the pinned submodule or checkout.
        // Changing the source, patch or build logic invalidates this task.
        val sourceDir = temporaryDir.resolve("source")
        files.sync {
            from(sourceDirectory)
            exclude(".git", ".git/**", "build/**")
            into(sourceDir)
        }
        execOperations.exec {
            workingDir(sourceDir)
            environment("GIT_CEILING_DIRECTORIES", sourceDir.parentFile.absolutePath)
            commandLine("git", "apply", "--no-index", "--whitespace=error-all",
                policyPatch.get().asFile.absolutePath)
        }
        // The root and its module directories.
        val sources = sourceDir.walkTopDown()
            .onEnter { directory -> directory == sourceDir || (!directory.name.startsWith(".") && directory.name != "build") }
            .filter { file -> file.isFile && file.extension == "c" }
            .sortedBy { file -> file.relativeTo(sourceDir).invariantSeparatorsPath }
            .toList()
        if (sources.isEmpty()) {
            throw GradleException("No asteriskd C sources found in ${sourceDir.absolutePath}")
        }
        val ndkDir = ndkDirectory.get().asFile
        val outputDir = outputDirectory.get().asFile
        outputDir.mkdirs()
        targetAbis.get().map { abi -> abi.toAsteriskdAbiTarget() }.forEach { target ->
            val output = outputDir.resolve("${target.androidAbi}/libasteriskd.so")
            output.parentFile.mkdirs()
            execOperations.exec {
                commandLine(
                    findNdkClang(ndkDir, target).absolutePath,
                    "-O2",
                    "-flto=full",
                    "-Wall",
                    "-Wextra",
                    "-std=c17",
                    "-fPIE",
                    "-pie",
                    "-I${sourceDir.absolutePath}",
                    "-ldl",
                    "-lz",
                    *sources.map(File::getAbsolutePath).toTypedArray(),
                    "-o",
                    output.absolutePath,
                )
            }
            if (!output.exists() || output.length() <= 0) {
                throw GradleException("Failed to build asteriskd: ${output.absolutePath}")
            }
        }
    }

    private fun findNdkClang(ndkDir: File, target: AsteriskdAbiTarget): File {
        val hostTag = when {
            System.getProperty("os.name").startsWith("Windows", ignoreCase = true) -> "windows-x86_64"
            System.getProperty("os.name").contains("Mac", ignoreCase = true) -> "darwin-x86_64"
            else -> "linux-x86_64"
        }
        val executableName = if (hostTag.startsWith("windows")) {
            "${target.clangTarget}${minSdk.get()}-clang.cmd"
        } else {
            "${target.clangTarget}${minSdk.get()}-clang"
        }
        return ndkDir.resolve("toolchains/llvm/prebuilt/$hostTag/bin/$executableName").also { clang ->
            if (!clang.exists()) {
                throw GradleException("Android NDK clang not found: ${clang.absolutePath}")
            }
        }
    }
}

private enum class AsteriskdAbiTarget(
    val androidAbi: String,
    val clangTarget: String,
) {
    Arm64("arm64-v8a", "aarch64-linux-android"),
    Arm32("armeabi-v7a", "armv7a-linux-androideabi"),
    X86("x86", "i686-linux-android"),
    X64("x86_64", "x86_64-linux-android"),
}

private fun String.toAsteriskdAbiTarget(): AsteriskdAbiTarget {
    return AsteriskdAbiTarget.entries.firstOrNull { target -> target.androidAbi == this }
        ?: throw GradleException("Unsupported asteriskd ABI: $this")
}




