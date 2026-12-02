plugins {
    id("com.android.application") version "9.5.2"
}

val voleSource = File(providers.gradleProperty("voleSource").orElse("").get())
require(voleSource.isAbsolute) {
    "Pass -PvoleSource=/absolute/path/to/Vole"
}
val sharedFixture = voleSource.resolve("tests/fixtures/http-js-platform.yaml")
require(sharedFixture.isFile) { "Missing shared plugin YAML at $sharedFixture" }
val voleJniLibs = providers.gradleProperty("voleJniLibs").orNull?.let(::File)
    ?: voleSource.resolve("dist/android")
require(voleJniLibs.isAbsolute && voleJniLibs.isDirectory) {
    "Build Vole's Android artifacts or pass -PvoleJniLibs=/absolute/path/to/android"
}

android {
    namespace = "io.github.yuandevteam.vole.jsprobe"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        applicationId = "io.github.yuandevteam.vole.jsprobe"
        minSdk = 26
        targetSdk = 36
    }

    sourceSets["main"].jniLibs.directories.add(voleJniLibs.path)
    sourceSets["main"].assets.directories.add(layout.buildDirectory.dir("fixture").get().asFile.path)
}

val copyFixture = tasks.register<Sync>("copyFixture") {
    from(sharedFixture)
    into(layout.buildDirectory.dir("fixture"))
}
tasks.named("preBuild") { dependsOn(copyFixture) }

dependencyLocking {
    lockAllConfigurations()
}

dependencies {
    implementation("com.squareup.okhttp3:okhttp:5.5.1")
}
