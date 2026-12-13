package org.nchebe.app.data

import android.content.Context
import org.nchebe.crypto.age.Age
import org.nchebe.crypto.age.HybridIdentity
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * App-private storage. Secrets are stored wrapped by Keystore ([org.nchebe.app.security.KeystoreProtection]);
 * records that reveal metadata (roster, register, activity log) are stored as age files sealed
 * to this phone's own identity. Nothing here is backed up (see AndroidManifest).
 */
class LocalStore(context: Context) {
    val root: File = File(context.filesDir, "nchebe").apply { mkdirs() }
    val vaultDir: File = File(root, "vault").apply { mkdirs() }
    val manifestDir: File = File(root, "manifests").apply { mkdirs() }
    val openedDir: File = File(context.cacheDir, "opened").apply { mkdirs() }
    val exportDir: File = File(context.cacheDir, "exports").apply { mkdirs() }

    fun file(name: String) = File(root, name)

    fun readBytes(name: String): ByteArray? = file(name).takeIf { it.exists() }?.readBytes()

    /** Atomic replace, so a crash mid-write never leaves a half-written key or record. */
    fun writeBytes(name: String, data: ByteArray) {
        val f = file(name)
        val tmp = File(root, "$name.tmp")
        tmp.writeBytes(data)
        Files.move(tmp.toPath(), f.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    }

    fun delete(name: String) = file(name).delete()

    fun readSealed(name: String, identity: HybridIdentity): ByteArray? =
        readBytes(name)?.let { Age.decrypt(it, listOf(identity)) }

    fun writeSealed(name: String, data: ByteArray, identity: HybridIdentity) =
        writeBytes(name, Age.encrypt(data, listOf(identity.recipient)))

    /** Decrypted copies handed to other apps are short-lived: wiped at every app start. */
    fun wipeOpenedCopies() {
        openedDir.listFiles()?.forEach { it.delete() }
    }

    companion object {
        const val IDENTITY_SEED = "identity.wrapped"
        const val MLDSA_SEED = "mldsa.wrapped"
        const val PROFILE = "profile.age"
        const val HISTORY = "roster-history.age"
        const val PENDING = "pending-change.age"
        const val REGISTER = "register.age"
        const val SETTINGS = "settings.age"
        const val ACTIVITY = "activity.age"
    }
}
