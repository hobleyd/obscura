plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// From scripts/build-android.sh: the Rust libraries and their Kotlin side.
val rust = rootDir.resolve("../target/android")

android {
    namespace = "obscura.app"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = property("obscuraId") as String
        minSdk = 35
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    sourceSets["main"].apply {
        kotlin.directories += rust.resolve("kotlin").path
        jniLibs.directories += rust.resolve("jniLibs").path
    }

    // Signed with your own key: OBSCURA_KEYSTORE and OBSCURA_KEYSTORE_PASSWORD.
    val keystore = providers.environmentVariable("OBSCURA_KEYSTORE").orNull
    if (keystore != null) {
        signingConfigs.create("own") {
            storeFile = file(keystore)
            storePassword = providers.environmentVariable("OBSCURA_KEYSTORE_PASSWORD").get()
            keyAlias = "obscura"
            keyPassword = storePassword
        }
    }

    buildTypes {
        debug { applicationIdSuffix = ".debug" }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (keystore != null) signingConfig = signingConfigs["own"]
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging.resources.excludes += "META-INF/{AL2.0,LGPL2.1}"
    // Google's encrypted list of dependencies, which only Google can read.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    lint {
        warningsAsErrors = true
        // Versions are raised on purpose, not because one came out.
        // ObsoleteSdkInt is only in what UniFFI writes.
        disable += setOf("ObsoleteSdkInt", "GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("androidx.credentials:credentials:1.6.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
    implementation("androidx.autofill:autofill:1.3.0")
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
}
