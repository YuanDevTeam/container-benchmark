plugins {
    id("com.android.application") version "9.5.2"
}

// This is an adb run-as test package. Both native libraries are release artifacts.
val matrixBuild = File(providers.gradleProperty("matrixBuild").get())
require(matrixBuild.isAbsolute)
layout.buildDirectory.set(matrixBuild.resolve("apk"))
val libraries = matrixBuild.resolve("jniLibs")
for (library in listOf("libvole.so", "libmatrix_driver.so")) {
    require(libraries.resolve("arm64-v8a/$library").isFile()) { "Missing $library" }
}
android {
    namespace = "io.github.yuandevteam.vole.matrix"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }
    defaultConfig {
        applicationId = "io.github.yuandevteam.vole.matrix"
        minSdk = 29
        targetSdk = 36
        versionCode = providers.gradleProperty("matrixVersion").get().toInt()
        versionName = "1.$versionCode"
        ndk { abiFilters += "arm64-v8a" }
    }
    sourceSets["main"].jniLibs.directories.add(libraries.path)
    packaging.jniLibs.keepDebugSymbols += "**/*.so"
    val store = System.getenv("MATRIX_STORE")
    if (!store.isNullOrEmpty()) {
        signingConfigs.getByName("debug") {
            storeFile = file(store)
            storePassword = System.getenv("MATRIX_STORE_PASSWORD")
            keyAlias = System.getenv("MATRIX_ALIAS")
            keyPassword = System.getenv("MATRIX_KEY_PASSWORD")
        }
    }
}
