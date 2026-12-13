pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "nchebe"

// The Nchebe Open SDK: pure Kotlin/JVM, no Android dependencies, unit-testable on any JVM.
// Dependencies point inward: app -> (lab, archive) -> governance -> crypto.
include(":sdk:crypto")      // age v1 format: mlkem768x25519 (X-Wing + HPKE) and X25519 recipients, hybrid signatures
include(":sdk:governance")  // signed hash-chained roster, two-approval changes, 2-of-3 recovery, security policy
include(":sdk:archive")     // archive register, readiness report, renewal planning, signed manifests
include(":sdk:lab")         // Quantum lab: reproducible PQC benchmarks for the open dataset

// The Android app: Keystore protection, share-sheet sealing, Compose UI.
include(":app")
