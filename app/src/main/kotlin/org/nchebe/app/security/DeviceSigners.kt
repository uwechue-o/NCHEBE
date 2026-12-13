package org.nchebe.app.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.annotation.RequiresApi
import org.nchebe.app.data.LocalStore
import org.nchebe.crypto.sign.HybridSigner
import org.nchebe.crypto.sign.JcaEcdsaSigner
import org.nchebe.crypto.sign.MessageSigner
import org.nchebe.crypto.sign.PublicKeyRef
import org.nchebe.crypto.sign.SignatureAlgorithm
import org.nchebe.crypto.sign.SignatureVerifier
import org.nchebe.crypto.sign.SoftwareMlDsaSigner
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Builds this phone's hybrid signing identity: ECDSA P-256 + ML-DSA-65.
 *
 *  - ECDSA P-256 always lives in Android Keystore (every supported phone has it).
 *  - ML-DSA-65 lives in Keystore on Android 17+ (API 37), where the platform added it.
 *  - Before that, ML-DSA-65 is a Bouncy Castle software key whose seed is wrapped by the
 *    hardware AES key. [HybridSigner.hardwareBacked] is then false, and the app says so.
 */
class DeviceSigners(private val store: LocalStore, private val protection: KeystoreProtection) {

    fun loadOrCreate(): HybridSigner = HybridSigner(ecdsa(), mlDsa())

    private val keyStore = KeyStore.getInstance(KeystoreProtection.ANDROID_KEYSTORE).apply { load(null) }

    private fun ecdsa(): MessageSigner {
        if (!keyStore.containsAlias(EC_ALIAS)) {
            val spec = KeyGenParameterSpec.Builder(EC_ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUnlockedDeviceRequired(true)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KeystoreProtection.ANDROID_KEYSTORE)
                .apply { initialize(spec) }.generateKeyPair()
        }
        val priv = keyStore.getKey(EC_ALIAS, null) as PrivateKey
        val pub = keyStore.getCertificate(EC_ALIAS).publicKey.encoded
        return JcaEcdsaSigner(priv, pub, hardwareBacked = isHardware(priv))
    }

    /**
     * The choice is made once and then kept: the roster records this phone's ML-DSA public key,
     * so it must never silently change (for example after an OS update adds Keystore ML-DSA).
     * Moving to a hardware key later is an explicit key replacement, approved like any other.
     */
    private fun mlDsa(): MessageSigner {
        if (store.readBytes(LocalStore.MLDSA_SEED) != null) return softwareMlDsa()
        if (Build.VERSION.SDK_INT >= 37) {
            try {
                return keystoreMlDsa()
            } catch (e: Exception) {
                // Some early Android 17 builds or devices may lack a KeyMint with ML-DSA.
                Log.w(TAG, "Keystore ML-DSA unavailable, using a wrapped software key", e)
            }
        }
        return softwareMlDsa()
    }

    @RequiresApi(37)
    private fun keystoreMlDsa(): MessageSigner {
        if (!keyStore.containsAlias(MLDSA_ALIAS)) {
            val spec = KeyGenParameterSpec.Builder(MLDSA_ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setUnlockedDeviceRequired(true)
                .build()
            // KeyProperties.KEY_ALGORITHM_ML_DSA_65 = "ML-DSA-65" (API 37).
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA_65, KeystoreProtection.ANDROID_KEYSTORE)
                .apply { initialize(spec) }.generateKeyPair()
        }
        val priv = keyStore.getKey(MLDSA_ALIAS, null) as PrivateKey
        val raw = SignatureVerifier.mlDsaRawFromSpki(keyStore.getCertificate(MLDSA_ALIAS).publicKey.encoded)
        val hw = isHardware(priv)
        return object : MessageSigner {
            override val algorithm = SignatureAlgorithm.ML_DSA_65
            override val publicKey = PublicKeyRef(algorithm, raw)
            override val hardwareBacked = hw
            // Pure ML-DSA, empty context: verifiable by Bouncy Castle and any FIPS 204 implementation.
            override fun sign(message: ByteArray): ByteArray =
                Signature.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA).run { initSign(priv); update(message); sign() }
        }
    }

    private fun softwareMlDsa(): MessageSigner {
        val wrapped = store.readBytes(LocalStore.MLDSA_SEED)
        val signer = if (wrapped != null) {
            val seed = protection.unwrap(wrapped, AAD)
            try { SoftwareMlDsaSigner.fromSeed(seed) } finally { seed.fill(0) }
        } else {
            SoftwareMlDsaSigner.generate().also { s ->
                val seed = s.seed()
                try { store.writeBytes(LocalStore.MLDSA_SEED, protection.wrap(seed, AAD)) } finally { seed.fill(0) }
            }
        }
        return signer
    }

    private fun isHardware(priv: PrivateKey): Boolean = try {
        val info = KeyFactory.getInstance(priv.algorithm, KeystoreProtection.ANDROID_KEYSTORE).getKeySpec(priv, KeyInfo::class.java)
        KeystoreProtection.levelOf(info).let { it == KeystoreProtection.SecurityLevel.TEE || it == KeystoreProtection.SecurityLevel.STRONGBOX }
    } catch (_: Exception) {
        false
    }

    private companion object {
        const val TAG = "Nchebe"
        const val EC_ALIAS = "nchebe.sign.ecdsa.v1"
        const val MLDSA_ALIAS = "nchebe.sign.mldsa65.v1"
        val AAD = "nchebe/mldsa-seed/v1".toByteArray()
    }
}
