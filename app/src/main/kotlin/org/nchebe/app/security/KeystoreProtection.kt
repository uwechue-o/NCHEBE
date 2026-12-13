package org.nchebe.app.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Wraps small secrets (the 32-byte age identity seed, a software ML-DSA seed) with a
 * hardware-backed AES-256-GCM key in Android Keystore.
 *
 * Why wrapping and not storing the key itself in hardware: Keystore can't hold ML-KEM keys
 * today. So the identity seed lives on disk encrypted under a key that never leaves the TEE or
 * StrongBox, and is unwrapped into memory only while in use. When KeyMint gains KEM support,
 * this becomes a one-module swap.
 *
 * Hardware protection depends on the phone: [securityLevel] reports what this device actually
 * gives, and the UI shows it plainly.
 */
class KeystoreProtection(private val context: Context, private val alias: String = "nchebe.wrap.v1") {

    enum class SecurityLevel { STRONGBOX, TEE, SOFTWARE, UNKNOWN }

    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun wrappingKey(): SecretKey =
        (keyStore.getKey(alias, null) as? SecretKey) ?: generate()

    private fun generate(): SecretKey {
        val wantStrongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        return try {
            generate(strongBox = wantStrongBox)
        } catch (_: StrongBoxUnavailableException) {
            generate(strongBox = false)
        }
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setIsStrongBoxBacked(strongBox)
            // Usable only while the phone is unlocked. Per-use biometric confirmation can be
            // layered on top as an organization policy option.
            .setUnlockedDeviceRequired(true)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            .apply { init(spec) }
            .generateKey()
    }

    /** Returns IV (12 B) || ciphertext+tag. Keystore picks the IV. [aad] binds the blob to its purpose. */
    fun wrap(plain: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey())
        cipher.updateAAD(aad)
        return cipher.iv + cipher.doFinal(plain)
    }

    fun unwrap(blob: ByteArray, aad: ByteArray): ByteArray {
        require(blob.size > 12 + 16) { "invalid wrapped blob" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, wrappingKey(), GCMParameterSpec(128, blob, 0, 12))
        cipher.updateAAD(aad)
        return cipher.doFinal(blob, 12, blob.size - 12)
    }

    val securityLevel: SecurityLevel
        get() = try {
            val key = wrappingKey()
            val info = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
            levelOf(info)
        } catch (_: Exception) {
            SecurityLevel.UNKNOWN
        }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"

        fun levelOf(info: KeyInfo): SecurityLevel =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> SecurityLevel.STRONGBOX
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> SecurityLevel.TEE
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> SecurityLevel.SOFTWARE
                    else -> SecurityLevel.UNKNOWN
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) SecurityLevel.TEE else SecurityLevel.SOFTWARE
            }
    }
}
