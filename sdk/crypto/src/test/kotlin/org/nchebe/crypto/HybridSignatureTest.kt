package org.nchebe.crypto

import org.nchebe.crypto.sign.HybridSignature
import org.nchebe.crypto.sign.HybridSigner
import org.nchebe.crypto.sign.HybridVerifier
import org.nchebe.crypto.sign.JcaEcdsaSigner
import org.nchebe.crypto.sign.SoftwareMlDsaSigner
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class HybridSignatureTest {
    private val signer = HybridSigner(JcaEcdsaSigner.generate(), SoftwareMlDsaSigner.generate())
    private val msg = "roster epoch 14".toByteArray()

    @Test fun validSignatureVerifies() {
        val sig = signer.sign("roster-change", msg)
        assertTrue(HybridVerifier.verify("roster-change", msg, signer.publicKey, sig))
        assertEquals(3309, sig.postQuantum.size) // ML-DSA-65
    }

    @Test fun bothHalvesAreRequired() {
        val sig = signer.sign("roster-change", msg)
        val other = HybridSigner(JcaEcdsaSigner.generate(), SoftwareMlDsaSigner.generate()).sign("roster-change", msg)
        assertFalse(HybridVerifier.verify("roster-change", msg, signer.publicKey, HybridSignature(sig.classical, other.postQuantum)))
        assertFalse(HybridVerifier.verify("roster-change", msg, signer.publicKey, HybridSignature(other.classical, sig.postQuantum)))
        assertFalse(HybridVerifier.verify("roster-change", msg, signer.publicKey, HybridSignature(sig.classical, ByteArray(0))))
    }

    @Test fun domainSeparationPreventsReplay() {
        val sig = signer.sign("roster-change", msg)
        assertFalse(HybridVerifier.verify("manifest", msg, signer.publicKey, sig))
    }

    @Test fun mlDsaSeedRestoresSameKey() {
        val a = SoftwareMlDsaSigner.generate()
        val b = SoftwareMlDsaSigner.fromSeed(a.seed())
        assertEquals(a.publicKey, b.publicKey)
    }
}
