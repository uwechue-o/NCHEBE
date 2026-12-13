package org.nchebe.governance

import org.nchebe.crypto.age.HybridIdentity
import org.nchebe.crypto.age.HybridRecipient

/**
 * Emergency recovery, kept separate from file access and membership:
 *
 *  - The organization has one recovery identity. Its recipient is added to every sealed file,
 *    so records survive even if every member's phone is lost, broken or seized.
 *  - Nobody holds that identity whole: its 32-byte seed is split [SecurityPolicy.recoveryThreshold]-
 *    of-[SecurityPolicy.recoveryShares] among trustees, and the whole seed is erased after the split.
 *  - One share alone reveals nothing, and it does not let a trustee read files or change membership.
 */
object Recovery {
    class Setup(val recipient: HybridRecipient, val shares: List<Shamir.Share>)

    fun createRecoveryKey(policy: SecurityPolicy): Setup {
        val identity = HybridIdentity.generate()
        val seed = identity.seedBytes()
        try {
            val shares = Shamir.split(seed, policy.recoveryThreshold, policy.recoveryShares)
            return Setup(identity.recipient, shares)
        } finally {
            seed.fill(0)
            identity.destroy()
        }
    }

    /** Rebuilds the recovery identity from enough shares. The caller must [HybridIdentity.destroy] it after use. */
    fun rebuild(shares: List<Shamir.Share>, expected: HybridRecipient): HybridIdentity {
        val seed = Shamir.combine(shares)
        try {
            val id = HybridIdentity.fromSeed(seed)
            if (id.recipient != expected) {
                id.destroy()
                throw IllegalStateException("these shares don't rebuild this organization's recovery key")
            }
            return id
        } finally {
            seed.fill(0)
        }
    }

    /**
     * A recovery drill: checks that the given shares rebuild the expected key, then erases it
     * immediately. Practise the procedure before an emergency.
     */
    fun drill(shares: List<Shamir.Share>, expected: HybridRecipient): Boolean = try {
        rebuild(shares, expected).destroy()
        true
    } catch (_: Exception) {
        false
    }
}
