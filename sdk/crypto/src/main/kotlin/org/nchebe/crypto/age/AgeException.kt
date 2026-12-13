package org.nchebe.crypto.age

/**
 * Every failure to open a file is an [AgeException]. Apps should show people one calm
 * message ("this file can't be opened with your keys") and keep [kind] for logs only:
 * distinguishing "wrong key" from "tampered" in the UI helps an attacker more than a user.
 */
class AgeException(val kind: Kind, message: String, cause: Throwable? = null) : Exception(message, cause) {
    enum class Kind {
        /** None of the supplied identities can unwrap any recipient stanza. */
        NO_MATCH,

        /** The header or payload is not well-formed age v1. */
        MALFORMED,

        /** A MAC or AEAD tag failed: the file was modified, truncated or extended. */
        TAMPERED,

        /** Recipients that must not be mixed (post-quantum with classical). */
        INCOMPATIBLE_RECIPIENTS,

        /** A valid age feature this library deliberately does not implement (scrypt, SSH, plugins). */
        UNSUPPORTED,
    }
}
