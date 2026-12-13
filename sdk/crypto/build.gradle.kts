// nchebe-crypto: the age v1 file format with its post-quantum recipient, plus hybrid signatures.
// Pure Kotlin/JVM so it runs, unchanged, on Android and on any desktop JVM (and in CI).
plugins {
    alias(libs.plugins.kotlin.jvm)
    `java-library`
}

kotlin { jvmToolchain(17) }

dependencies {
    api(libs.bouncycastle.prov)
    testImplementation(libs.junit)
    testImplementation(kotlin("test-junit"))
}

tasks.test {
    // Set AGE_BIN to a reference `age` binary to run the two-way interoperability tests.
    environment("AGE_BIN", System.getenv("AGE_BIN") ?: "")
    environment("AGE_KEYGEN_BIN", System.getenv("AGE_KEYGEN_BIN") ?: "")
    testLogging { events("failed", "skipped"); showStandardStreams = true }
}
