plugins {
    alias(libs.plugins.kotlin.jvm)
    `java-library`
}

kotlin { jvmToolchain(17) }

dependencies {
    api(project(":sdk:governance"))
    testImplementation(libs.junit)
    testImplementation(kotlin("test-junit"))
}
