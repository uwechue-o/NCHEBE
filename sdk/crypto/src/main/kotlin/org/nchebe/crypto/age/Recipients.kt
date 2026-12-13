package org.nchebe.crypto.age

/** Someone a file can be sealed to. */
interface Recipient {
    /** Wraps the 16-byte file key into one or more stanzas. */
    fun wrap(fileKey: ByteArray): List<Stanza>

    /**
     * Recipients may only be combined when their label sets are equal. The post-quantum
     * recipient carries `postquantum`, so a file can never silently mix in a classical
     * recipient that would undo its quantum resistance. This matches age v1.3.
     */
    val labels: Set<String> get() = emptySet()

    /** The age stanza type this recipient produces: the algorithm identifier. */
    val stanzaType: String

    /** The `age1…` string form. */
    fun encode(): String
}

/** Something that can open files: holds a private key. */
interface Identity {
    /**
     * Returns the file key if this identity opens [stanza], or null if the stanza is not
     * for it. Throws [AgeException] (MALFORMED) for a stanza of its type that is invalid.
     */
    fun unwrap(stanza: Stanza): ByteArray?

    val recipient: Recipient

    /** Best-effort zeroing of private key material. */
    fun destroy()
}

// ---------------------------------------------------------------- post-quantum: mlkem768x25519

/** age's post-quantum hybrid recipient: HPKE with X-Wing (ML-KEM-768 + X25519). `age1pq1…` */
class HybridRecipient(val publicKey: ByteArray) : Recipient {
    init { require(publicKey.size == XWing.PUBLIC_KEY_SIZE) { "invalid mlkem768x25519 public key" } }

    override val stanzaType get() = TYPE
    override val labels: Set<String> get() = setOf("postquantum")

    override fun wrap(fileKey: ByteArray): List<Stanza> {
        val (sharedSecret, enc) = XWing.encapsulate(publicKey)
        val body = Hpke.seal(sharedSecret, INFO, fileKey) // 16 B key + 16 B tag
        sharedSecret.fill(0)
        return listOf(Stanza(TYPE, listOf(Header.encodeB64(enc)), body))
    }

    override fun encode(): String = Bech32.encode(HRP, publicKey)
    override fun equals(other: Any?) = other is HybridRecipient && other.publicKey.contentEquals(publicKey)
    override fun hashCode() = publicKey.contentHashCode()
    override fun toString() = encode().let { it.take(16) + "…" + it.takeLast(6) }

    companion object {
        const val TYPE = "mlkem768x25519"
        const val HRP = "age1pq"
        internal val INFO = "age-encryption.org/$TYPE".toByteArray(Charsets.US_ASCII)

        fun parse(s: String): HybridRecipient {
            val (hrp, data) = Bech32.decode(s)
            require(hrp == HRP) { "not a post-quantum age recipient" }
            return HybridRecipient(data)
        }
    }
}

/**
 * Post-quantum hybrid identity. One 32-byte seed is the whole private key
 * (`AGE-SECRET-KEY-PQ-1…`): easy to wrap in hardware, back up, and split for recovery.
 */
class HybridIdentity private constructor(private val seed: ByteArray) : Identity {
    private var keys: XWing.Keys? = null

    private fun keys(): XWing.Keys = keys ?: XWing.expand(seed).also { keys = it }

    override val recipient: HybridRecipient by lazy { HybridRecipient(keys().publicKey) }

    override fun unwrap(stanza: Stanza): ByteArray? {
        if (stanza.type != HybridRecipient.TYPE) return null
        if (stanza.args.size != 1) throw AgeException(AgeException.Kind.MALFORMED, "invalid mlkem768x25519 stanza")
        val enc = Header.decodeB64(stanza.args[0])
        if (enc.size != XWing.CIPHERTEXT_SIZE || stanza.body.size != 32) {
            throw AgeException(AgeException.Kind.MALFORMED, "invalid mlkem768x25519 stanza")
        }
        val ss = XWing.decapsulate(keys(), enc)
        return Hpke.open(ss, HybridRecipient.INFO, stanza.body).also { ss.fill(0) }
    }

    /** A copy of the 32-byte seed, for hardware wrapping or recovery splitting. Zero it after use. */
    fun seedBytes(): ByteArray = seed.copyOf()

    fun encode(): String = Bech32.encode(HRP, seed).uppercase()

    override fun destroy() {
        seed.fill(0)
        keys?.destroy()
        keys = null
    }

    companion object {
        const val HRP = "AGE-SECRET-KEY-PQ-"

        fun generate(): HybridIdentity = HybridIdentity(Primitives.randomBytes(XWing.SEED_SIZE))

        fun fromSeed(seed: ByteArray): HybridIdentity {
            require(seed.size == XWing.SEED_SIZE) { "seed must be 32 bytes" }
            return HybridIdentity(seed.copyOf())
        }

        fun parse(s: String): HybridIdentity {
            val (hrp, data) = Bech32.decode(s.trim())
            require(hrp.equals(HRP, ignoreCase = true)) { "not a post-quantum age identity" }
            return fromSeed(data).also { data.fill(0) }
        }
    }
}

// ---------------------------------------------------------------- classical: X25519

/** age's classical X25519 recipient (`age1…`). Supported so Nchebe can read and renew older files. */
class X25519Recipient(val publicKey: ByteArray) : Recipient {
    init { require(publicKey.size == 32) { "invalid X25519 public key" } }

    override val stanzaType get() = TYPE

    override fun wrap(fileKey: ByteArray): List<Stanza> {
        val eph = Primitives.randomBytes(32)
        val ephPub = Primitives.x25519Public(eph)
        val shared = try { Primitives.x25519(eph, publicKey) } finally { eph.fill(0) }
        val wrapKey = Primitives.hkdf(ephPub + publicKey, shared, INFO, 32)
        shared.fill(0)
        val body = Primitives.chachaSeal(wrapKey, ByteArray(12), fileKey).also { wrapKey.fill(0) }
        return listOf(Stanza(TYPE, listOf(Header.encodeB64(ephPub)), body))
    }

    override fun encode(): String = Bech32.encode(HRP, publicKey)
    override fun equals(other: Any?) = other is X25519Recipient && other.publicKey.contentEquals(publicKey)
    override fun hashCode() = publicKey.contentHashCode()
    override fun toString() = encode()

    companion object {
        const val TYPE = "X25519"
        const val HRP = "age"
        internal const val INFO = "age-encryption.org/v1/X25519"

        fun parse(s: String): X25519Recipient {
            val (hrp, data) = Bech32.decode(s)
            require(hrp == HRP) { "not an X25519 age recipient" }
            return X25519Recipient(data)
        }
    }
}

class X25519Identity private constructor(private val secret: ByteArray) : Identity {
    override val recipient: X25519Recipient by lazy { X25519Recipient(Primitives.x25519Public(secret)) }

    override fun unwrap(stanza: Stanza): ByteArray? {
        if (stanza.type != X25519Recipient.TYPE) return null
        if (stanza.args.size != 1) throw AgeException(AgeException.Kind.MALFORMED, "invalid X25519 stanza")
        val ephPub = Header.decodeB64(stanza.args[0])
        if (ephPub.size != 32 || stanza.body.size != 32) throw AgeException(AgeException.Kind.MALFORMED, "invalid X25519 stanza")
        val shared = Primitives.x25519(secret, ephPub)
        val wrapKey = Primitives.hkdf(ephPub + recipient.publicKey, shared, X25519Recipient.INFO, 32)
        shared.fill(0)
        return Primitives.chachaOpen(wrapKey, ByteArray(12), stanza.body).also { wrapKey.fill(0) }
    }

    fun encode(): String = Bech32.encode(HRP, secret).uppercase()
    override fun destroy() = secret.fill(0)

    companion object {
        const val HRP = "AGE-SECRET-KEY-"

        fun generate() = X25519Identity(Primitives.randomBytes(32))

        fun parse(s: String): X25519Identity {
            val (hrp, data) = Bech32.decode(s.trim())
            require(hrp.equals(HRP, ignoreCase = true)) { "not an X25519 age identity" }
            require(data.size == 32) { "invalid X25519 identity" }
            return X25519Identity(data)
        }
    }
}
