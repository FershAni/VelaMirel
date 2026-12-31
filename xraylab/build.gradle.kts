import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val nativeOutput = layout.buildDirectory.dir("generated/xrayJni")
android {
    namespace = "app.velamirel.xraylab"
    compileSdk = 36
    ndkVersion = "27.2.12479018"
    defaultConfig {
        minSdk = 24
        testInstrumentationRunner = "android.test.InstrumentationTestRunner"
        consumerProguardFiles("consumer-rules.pro")
    }
    buildFeatures { compose = true }
    if (providers.gradleProperty("velaUiChecks").isPresent) {
        sourceSets.getByName("debug").java.srcDir("src/uiFixture/java")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlin { compilerOptions { jvmTarget.set(JvmTarget.JVM_17) } }
    sourceSets.getByName("main").jniLibs.srcDir(nativeOutput)
    // Synthetic helpers are never part of a library/app variant.
    sourceSets.getByName("test").java.srcDir("src/catalogTestShared/java")
    sourceSets.getByName("androidTest").java.srcDir("src/catalogTestShared/java")
}

val sdkDir = androidComponents.sdkComponents.sdkDirectory
val testPlatform = "platforms/android-${android.compileSdk}/optional"
dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.05.00"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.4")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.9.4")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.core:core-ktx:1.17.0")
    implementation("com.google.code.gson:gson:2.14.0")
    implementation("com.google.zxing:core:3.6.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.snakeyaml:snakeyaml-engine:2.10")
    testImplementation("junit:junit:4.13.2")
    // Platform JUnit 3 stubs are provided by Android and only needed to compile the isolated test APK.
    androidTestCompileOnly(files(sdkDir.map { it.file("$testPlatform/android.test.base.jar") }))
}

val goTool = providers.environmentVariable("VELA_GO").orElse("go")
val host = System.getProperty("os.name").lowercase()
val ndkHost = when {
    host.contains("windows") -> "windows-x86_64"
    host.contains("mac") -> "darwin-x86_64"
    else -> "linux-x86_64"
}
val nativeDir = file("native")
val ndkVer = android.ndkVersion
val builds = listOf(
    Triple("arm64-v8a", "arm64", "aarch64-linux-android"),
    Triple("armeabi-v7a", "arm", "armv7a-linux-androideabi"),
    Triple("x86", "386", "i686-linux-android"),
    Triple("x86_64", "amd64", "x86_64-linux-android"),
).map { (abi, arch, triple) ->
    val lib = nativeOutput.map { it.file("$abi/libvelaxray.so") }
    tasks.register<Exec>("buildXray_$arch") {
        workingDir(nativeDir)
        inputs.files(fileTree(nativeDir) { include("*.go", "*.c", "go.mod", "go.sum", "exports.map"); exclude("*_test.go") })
        inputs.property("ndk", ndkVer)
        inputs.property("go", goTool)
        outputs.file(lib)
        doFirst {
            val bin = sdkDir.get().asFile.resolve("ndk/$ndkVer/toolchains/llvm/prebuilt/$ndkHost/bin")
            val ext = if (host.contains("windows")) ".cmd" else ""
            val compiler = bin.resolve("${triple}24-clang$ext")
            check(compiler.isFile) { "Missing Android compiler: $compiler" }
            val out = lib.get().asFile
            out.parentFile.mkdirs()
            environment("PATH", bin.absolutePath + File.pathSeparator + System.getenv("PATH"))
            environment("CC", compiler.absolutePath)
            environment("GOOS", "android")
            environment("GOARCH", arch)
            if (arch == "arm") environment("GOARM", "7")
            environment("CGO_ENABLED", "1")
            // Xray v26.12.22 pulls in anet, which uses net.zoneCache on Android.
            commandLine(goTool.get(), "build", "-mod=readonly", "-buildmode=c-shared", "-trimpath",
                "-ldflags", "-s -w -checklinkname=0 '-extldflags=-Wl,-z,max-page-size=16384,--build-id=sha1,--version-script=${nativeDir.resolve("exports.map").invariantSeparatorsPath}'",
                "-o", out.absolutePath, ".")
        }
    }
}
tasks.configureEach {
    if (name.startsWith("merge") && name.endsWith("JniLibFolders")) dependsOn(builds)
}
