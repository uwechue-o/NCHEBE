plugins {
    alias(libs.plugins.kotlin.jvm)
    `java-library`
}

kotlin { jvmToolchain(17) }

dependencies {
    api(project(":sdk:crypto"))
    testImplementation(libs.junit)
    testImplementation(kotlin("test-junit"))
}
