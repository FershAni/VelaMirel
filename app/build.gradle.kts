import java.util.Properties
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

data class RustAbiTarget(
    val abi: String,
    val rustTriple: String,
    val linkerEnvVar: String,
    val clangPrefix: String,
)

val shippingAbis = listOf(
    RustAbiTarget(
        abi = "arm64-v8a",
        rustTriple = "aarch64-linux-android",
        linkerEnvVar = "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER",
        clangPrefix = "aarch64-linux-android",
    ),
    RustAbiTarget(
        abi = "armeabi-v7a",
        rustTriple = "armv7-linux-androideabi",
        linkerEnvVar = "CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER",
        clangPrefix = "armv7a-linux-androideabi",
    ),
    RustAbiTarget(
        abi = "x86_64",
        rustTriple = "x86_64-linux-android",
        linkerEnvVar = "CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER",
        clangPrefix = "x86_64-linux-android",
    ),
    RustAbiTarget(
        abi = "x86",
        rustTriple = "i686-linux-android",
        linkerEnvVar = "CARGO_TARGET_I686_LINUX_ANDROID_LINKER",
        clangPrefix = "i686-linux-android",
    ),
)

// Use one copy of the distribution notices for all variants, including offline TV builds.
val licenseAssetsDir = layout.buildDirectory.dir("generated/licenseAssets")
val licenseAssets = tasks.register<Sync>("prepareLicenseAssets") {
    val notices = listOf("LICENSE", "THIRD_PARTY_LICENSES.txt").map { rootProject.file(it) }
    notices.forEach { inputs.file(it) }
    from(notices)
    into(licenseAssetsDir)
}
tasks.named("preBuild").configure { dependsOn(licenseAssets) }

val minAndroidApi = 24
val rustJniOutputDir = layout.buildDirectory.dir("generated/rustJniLibs")
val uiChecks = providers.gradleProperty("velaUiChecks").isPresent

android {
    namespace = "app.velamirel.client"
    if (uiChecks) {
        sourceSets.getByName("testDebug").java.srcDir("src/uiTest/java")
        testOptions.unitTests.isIncludeAndroidResources = true
    }
    compileSdk = 36
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "app.velamirel.client"
        minSdk = minAndroidApi
        targetSdk = 35
        versionCode = 13
        versionName = "1.1.1"
        testInstrumentationRunner = "android.test.InstrumentationTestRunner"

        ndk {
            abiFilters.addAll(shippingAbis.map { it.abi })
        }
    }

    val keystorePropsFile = rootProject.file("keystore.properties")
    // Local verification builds must not load production credentials.
    val testRelease = providers.gradleProperty("velaTestRelease").map(String::toBoolean).getOrElse(false)
    val hasReleaseSigning = !testRelease && keystorePropsFile.isFile
    signingConfigs {
        if (hasReleaseSigning) {
            val props = Properties().apply {
                keystorePropsFile.inputStream().use { load(it) }
            }
            create("release") {
                storeFile = rootProject.file(props.getProperty("storeFile"))
                storePassword = props.getProperty("storePassword")
                keyAlias = props.getProperty("keyAlias")
                keyPassword = props.getProperty("keyPassword")
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildFeatures {
        buildConfig = true
        compose = true
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            if (testRelease) {
                applicationIdSuffix = ".testbuild"
                versionNameSuffix = "-test"
                signingConfig = signingConfigs.getByName("debug")
            } else if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
        }
    }

    sourceSets {
        getByName("main") {
            assets.srcDir(licenseAssetsDir)
            jniLibs.srcDirs(
                "src/main/prebuiltLibs",
                rustJniOutputDir,
            )
        }
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    splits {
        abi {
            // AGP needs a single resource archive for bundleRelease with R8 shrinking.
            isEnable = !providers.gradleProperty("velaBundleOnly").map(String::toBoolean).getOrElse(false)
            reset()
            include(*shippingAbis.map { it.abi }.toTypedArray())
            isUniversalApk = true
        }
    }
}

dependencies {
    implementation(project(":xraylab"))
    if (uiChecks) {
        testImplementation("org.robolectric:robolectric:4.15.1")
        testImplementation("androidx.compose.ui:ui-test-junit4")
        debugImplementation("androidx.compose.ui:ui-test-manifest")
    }
    androidTestCompileOnly(files(androidComponents.sdkComponents.sdkDirectory.map {
        it.file("platforms/android-${android.compileSdk}/optional/android.test.base.jar")
    }))
    implementation(platform("androidx.compose:compose-bom:2025.05.00"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.4")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.animation:animation")
    implementation("androidx.core:core-ktx:1.17.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.9.4")
    implementation("com.google.android.material:material:1.13.0")
    implementation("com.google.code.gson:gson:2.14.0")
    testImplementation("junit:junit:4.13.2")
}

if (uiChecks) {
    val snapshotFolder = layout.buildDirectory.dir("outputs/chg-142/after")
    tasks.withType<org.gradle.api.tasks.testing.Test>().matching { it.name == "testDebugUnitTest" }.configureEach {
        systemProperty("robolectric.dependency.repo.url", "https://repo.maven.apache.org/maven2")
        systemProperty("vela.screens", snapshotFolder.get().asFile.absolutePath)
        outputs.dir(snapshotFolder)
        maxHeapSize = "3g"
    }
}

val isWindowsHost = System.getProperty("os.name").startsWith("Windows", ignoreCase = true)
val rustWorkspaceDir = rootProject.file("rust-core")
val cargoBinary: String = run {
    val homeCargo = File(System.getProperty("user.home"), ".cargo/bin/" + if (isWindowsHost) "cargo.exe" else "cargo")
    if (homeCargo.isFile) homeCargo.absolutePath else "cargo"
}

val perAbiRustTasks = shippingAbis.map { target ->
    val taskSuffix = target.abi
        .split('-', '_')
        .joinToString("") { part -> part.replaceFirstChar { it.uppercaseChar() } }
    tasks.register<Exec>("buildVelacore$taskSuffix") {
        group = "rust"
        description = "Compiles libvelacore.so for ${target.abi} (${target.rustTriple})"
        workingDir = rustWorkspaceDir

        inputs.dir(rustWorkspaceDir.resolve("crates"))
        inputs.file(rustWorkspaceDir.resolve("Cargo.toml"))
        inputs.file(rustWorkspaceDir.resolve("Cargo.lock"))
        inputs.file(rustWorkspaceDir.resolve(".cargo/config.toml"))
        val cargoHome = providers.environmentVariable("CARGO_HOME")
            .orElse(File(System.getProperty("user.home"), ".cargo").absolutePath)
        inputs.property("cargoHome", cargoHome)

        val perAbiTargetDir = rustWorkspaceDir.resolve("target-android/${target.abi}")
        val builtSo = perAbiTargetDir.resolve("${target.rustTriple}/android-jni/libvelacore.so")
        val stagedAbiDir = rustJniOutputDir.map { it.dir(target.abi) }
        outputs.file(stagedAbiDir.map { it.file("libvelacore.so") })

        doFirst {
            // Never inherit shell RUSTFLAGS/CARGO_ENCODED_RUSTFLAGS (they override .cargo/config.toml 16 KiB flags)
            environment.remove("RUSTFLAGS")
            environment.remove("CARGO_ENCODED_RUSTFLAGS")
            environment("CARGO_BUILD_WARNINGS", "deny")

            val prebuiltHost = if (isWindowsHost) "windows-x86_64" else "linux-x86_64"
            val driverExt = if (isWindowsHost) ".cmd" else ""
            val exeExt = if (isWindowsHost) ".exe" else ""
            val binDir = android.ndkDirectory
                .resolve("toolchains/llvm/prebuilt/$prebuiltHost/bin")
            val linkerPath = binDir.resolve("${target.clangPrefix}${minAndroidApi}-clang$driverExt")
            val arPath = binDir.resolve("llvm-ar$exeExt")
            if (!linkerPath.isFile) {
                throw GradleException("NDK linker not found at ${linkerPath.absolutePath}")
            }
            if (!arPath.isFile) {
                throw GradleException("NDK llvm-ar not found at ${arPath.absolutePath}")
            }
            val underscoredTriple = target.rustTriple.replace('-', '_')
            environment(target.linkerEnvVar, linkerPath.absolutePath)
            environment("CC_$underscoredTriple", linkerPath.absolutePath)
            environment("AR_$underscoredTriple", arPath.absolutePath)
            environment("CARGO_TARGET_DIR", perAbiTargetDir.absolutePath)

            // Rust embeds dependency source locations even in stripped panic messages.
            // Append to the Android target flags so the build ID and 16 KiB flags survive.
            val home = rustWorkspaceDir.resolve(cargoHome.get()).canonicalPath
                .replace("\\", "\\\\").replace("\"", "\\\"")
            val paths = temporaryDir.resolve("source-paths.toml")
            paths.writeText(
                """[target.'cfg(target_os = "android")']
                  |rustflags = ["--remap-path-prefix=$home=/cargo"]
                  |""".trimMargin()
            )
            args("--config", paths.absolutePath)
        }

        executable = cargoBinary
        args(
            "rustc",
            "--locked",
            "--target",
            target.rustTriple,
            "--profile",
            "android-jni",
            "--crate-type",
            "cdylib",
            "-p",
            "velacore-ffi",
            "--lib",
        )

        doLast {
            if (!builtSo.isFile) {
                throw GradleException("Expected Rust cdylib missing: ${builtSo.absolutePath}")
            }
            val destFile = stagedAbiDir.get().file("libvelacore.so").asFile
            destFile.parentFile.mkdirs()
            builtSo.copyTo(destFile, overwrite = true)
        }
    }
}

val buildVelacoreAllAbis = tasks.register("buildVelacoreAllAbis") {
    group = "rust"
    description = "Builds and stages libvelacore.so across all shipping Android ABIs"
    dependsOn(perAbiRustTasks)
}

tasks.matching { task ->
    task.name.startsWith("merge") && task.name.endsWith("JniLibFolders")
}.configureEach {
    dependsOn(buildVelacoreAllAbis)
}
