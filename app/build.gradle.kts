plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.example.mdocverifier"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.example.mdocverifier"
        minSdk = 29
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"

        // Multipaz longfellow native lib (libzkp.so) ships only for these ABIs.
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
    }
}

dependencies {
    implementation("com.airbnb.android:lottie-compose:6.6.3")
    // Multipaz core + Google longfellow-zk (ZK verification).
    implementation("org.multipaz:multipaz:0.99.0")
    implementation("org.multipaz:multipaz-longfellow:0.99.0")

    // Embedded HTTP server for the OpenID4VP request_uri + response_uri endpoints.
    implementation("org.nanohttpd:nanohttpd:2.3.1")

    // BouncyCastle for X25519 ECDH + HKDF (OpenID4VP-over-BLE session encryption).
    implementation("org.bouncycastle:bcprov-jdk18on:1.77")

    // Nimbus JOSE+JWT: sign the OpenID4VP request (ES256 + x5c) and decrypt the direct_post.jwt (JWE) response.
    implementation("com.nimbusds:nimbus-jose-jwt:9.37.3")

    // QR generation for cross-device engagement.
    implementation("com.google.zxing:core:3.5.3")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3")

    // Compose UI
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.activity:activity-compose:1.8.0")
    implementation("androidx.compose.ui:ui:1.6.0")
    implementation("androidx.compose.material3:material3:1.1.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.7.0")
}
