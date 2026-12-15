# Nchebe

[![Tests](https://github.com/uwechue-o/NCHEBE/actions/workflows/tests.yml/badge.svg)](https://github.com/uwechue-o/NCHEBE/actions/workflows/tests.yml)

**Community-owned security for the post-quantum era.** Nchebe helps a small newsroom or human
rights group keep its most sensitive records private for decades, recover when a phone is lost,
and stay in control of its own keys, without a security department and without handing those keys
to an outside company.

*Nchebe* is a Nigerian word for defense or protection.

<p align="center">
  <img src="docs/screenshots/onboarding.png" width="200" alt="Creating your keys on the phone">
  <img src="docs/screenshots/readiness.png" width="200" alt="The readiness view">
  <img src="docs/screenshots/recovery.png" width="200" alt="Handing out emergency recovery shares">
  <img src="docs/screenshots/lab.png" width="200" alt="Quantum lab benchmarks">
</p>

**Walkthrough videos:** [7-minute overview](docs/Nchebe_walkthrough_7min.mp4) of the problem,
how Nchebe works and how it's used, and a [12-minute technical deep dive](docs/Nchebe_technical_walkthrough.mp4)
through the code for developers.

## Why it exists

Small newsrooms and human rights groups keep records that must stay private for decades: a
source's identity, a witness statement, an interview recording. Their files are locked with strong
encryption, but the *keys* to those files are handed over using methods that a large enough
quantum computer could one day break, so files copied today could be read later. Tools like `age`
and AgePony already protect one careful person against that risk. What none of them offers is a way
for a **whole organization** to manage its protection together as people join, leave and lose
phones. That is what Nchebe adds.

## What a team can do with it

- **Seal files** so that every current member can open them, with protection designed to resist
  future quantum computers. Sealing works from any app's share menu.
- **Hold keys on their own phones.** No server, account or company ever has them.
- **Add and remove members in person**, by QR code. Every change needs two members to approve it.
- **Recover from a lost, broken or seized phone** with any two of three trusted members, and
  practise that recovery before an emergency.
- **See how prepared they are** in a readiness view, and renew old files onto stronger protection.
- **Set their own security rules**, above safe minimums that can't be lowered.
- **Measure their own phones** in the Quantum lab, contributing to an open dataset on whether
  affordable Android phones can do this comfortably.

> Encryption is the foundation, not the invention. Every Nchebe file is a standard
> [age](https://age-encryption.org) v1 file using age's post-quantum `mlkem768x25519` recipient,
> so it opens in the `age` tool and in AgePony, and theirs open in Nchebe. No lock-in.

**Status:** a working prototype, not yet independently reviewed. Don't use it to protect real
people yet; see [Status and known gaps](#status-and-known-gaps).

## Repository layout

```
sdk/                     Nchebe Open SDK: pure Kotlin/JVM, no Android dependencies
  crypto/                age v1 format: X-Wing (ML-KEM-768 + X25519) + HPKE recipient, X25519,
                         STREAM payload, armor, header inspection, header-only renewal;
                         hybrid ECDSA P-256 + ML-DSA-65 signatures; canonical encoding
  governance/            signed hash-chained roster, two-approval changes, proof of possession,
                         Shamir k-of-n recovery, community security policy with safe floors
  archive/               archive register, readiness report, renewal planner and safe renewal,
                         hybrid-signed manifests ("trust now, forge later")
  lab/                   Quantum lab: reproducible PQC benchmarks for the open dataset
app/                     Android app (Kotlin, Jetpack Compose, Material 3)
  security/              Keystore wrapping key, device signers (Keystore ML-DSA on Android 17+)
  data/                  local sealed storage, repository, multi-part QR framing
  ui/                    readiness, vault, team, recovery, policy, Quantum lab; share target
  work/                  daily local security-review reminder (WorkManager)
```

Dependencies point inward: `app → (archive, lab) → governance → crypto`.

## Build and test

Requirements: JDK 17 and the Android SDK with platform 37.2 (`local.properties` points at it).

```bash
./gradlew :sdk:crypto:test :sdk:governance:test :sdk:archive:test :sdk:lab:test   # SDK, on any JVM
./gradlew :app:testDebugUnitTest                                                # app unit tests
./gradlew :app:assembleDebug                                                    # debug APK
```

### Interoperability with the reference `age` tool

The interop tests (Kotlin seals → `age` opens, `age` seals → Kotlin opens, identical public keys
from the same seed, and `age` refusing the same 1,200 damaged files that Nchebe refuses) run when
you point them at age v1.3+ binaries:

```bash
AGE_BIN=/path/to/age AGE_KEYGEN_BIN=/path/to/age-keygen ./gradlew :sdk:crypto:test
```

Without those variables they are skipped. **They haven't been run in this repository yet**,
so do that before relying on interoperability claims.

## Design at a glance

| Layer | What it does | Where |
|---|---|---|
| File encryption | age v1, `mlkem768x25519` recipients (HPKE, KEM 0x647a X-Wing, HKDF-SHA256, ChaCha20-Poly1305); 64 KiB STREAM chunks; ~1.2 KB per recipient | `sdk/crypto/.../age` |
| Algorithm identifiers | Each stanza names its lock method in plain text, readable without any key: the hook for crypto-agility | `Age.inspect` |
| Identity protection | 32-byte X-Wing seed wrapped by a hardware AES-256-GCM Keystore key (StrongBox if present); ML-KEM keys can't live in Keystore yet | `app/.../KeystoreProtection.kt` |
| Signatures | ECDSA P-256 (Keystore) + ML-DSA-65 (Keystore on API 37+, else wrapped software key); both must verify (AND, never OR) | `sdk/crypto/.../sign`, `app/.../DeviceSigners.kt` |
| Membership | Hash-chained roster; every change needs the policy's approvals (2 by default) plus proof of possession of new keys; removed members can't approve their own removal | `sdk/governance/Roster.kt` |
| Emergency recovery | Organization recovery key on every file; its seed split 2-of-3 (Shamir over GF(256), constant time); drills rebuild, check and erase | `Shamir.kt`, `Recovery.kt` |
| Policy | Communities set their own policy above mandatory floors (hybrid PQ, verified recipients, ≥2 approvals, ≥2-of-n recovery, yearly reviews); changes need approvals | `SecurityPolicy.kt` |
| Readiness | PQ vs classical vs unknown files, recovery status, drills due, keys due, verified identities, from headers only | `Readiness.kt` |
| Renewal | Header-only (routine) vs full re-encryption (member left, key compromised, classical lock); safe order: re-seal → verify → atomic replace → record | `Renewal.kt` |
| Authenticity | Manifest with SHA-256 + SHA3-512 and a hybrid signature; a secondary deliverable, not a forensic platform | `SignedManifest.kt` |
| Quantum lab | Keygen, encaps/decaps, sign/verify, throughput, overhead; CSV for the open dataset | `sdk/lab` |
| Exchange | Member cards, roster changes and shares travel in person as looping multi-part QR codes, because PQ keys don't fit in one code | `MultipartQr.kt` |

## What Nchebe does and doesn't protect

Protects: file contents against harvest-now-decrypt-later; tampering, reordering and truncation;
a single lost or seized phone (2-of-3 recovery); a single compromised member adding eavesdroppers.

Doesn't protect against: someone who controls an unlocked phone; an authorized recipient who
leaks a file; unencrypted copies left in the app a file came from; metadata (who, when, how big);
copies collected before a renewal; or mistakes in Nchebe's own code. That last one is why it needs
an early design review, an independent code review and published tests.

## Status and known gaps

This is the basic code and infrastructure, not a release. It hasn't been audited, so **don't use
it to protect real people yet.**

- **Verified:** all SDK unit tests pass (age round trips across chunk boundaries, every single-byte
  modification rejected, 1,200 varied damaged copies rejected, truncation/extension rejected,
  mixing PQ and classical refused, header-only and full renewal, hybrid signatures, roster rules,
  Shamir, policy floors, readiness, manifests).
  The debug and R8 release builds compile.
- **Smoke-tested on the Android 17 (API 37) emulator:** onboarding, creating an organization,
  setting up 2-of-3 recovery, a successful recovery drill, sealing a file through the picker (it is
  a standard `age-encryption.org/v1` file with an `mlkem768x25519` stanza), opening it again, and
  the Quantum lab (X-Wing encapsulation ≈ 3.7 ms, ML-DSA-65 signing ≈ 9.8 ms, sealing ≈ 18.5 MB/s
  on the emulator).
- **Keystore ML-DSA:** the framework accepts `KeyProperties.KEY_ALGORITHM_ML_DSA_65` (it builds an
  `ML_DSA` / `ML_DSA_65` KeyMint request), but the emulator's KeyMint refuses it
  (`TRANSACTION_FAILED`), so the app fell back to the wrapped software key and labelled it as such.
  Test on real Android 17 hardware, including the `Signature` name `"ML-DSA"`. Once a phone has
  picked software or hardware, it keeps that choice: moving later is an explicit key replacement.
- **Not yet verified:** interop against the reference `age` binary (see above), and the share-menu
  target with a real sending app (adb can't grant it a MediaStore file it doesn't own; the same
  sealing code path works through the picker).
- **To do:** camera QR scanning (frames and the assembler exist, but you paste text today);
  per-use biometric confirmation as a policy option; making the register's signed-change log match
  the roster's; signed manifests surfaced in the UI; partial-plaintext handling on very large opens;
  encrypting the pending-change exchange in transit (it carries public data only today); instrumented
  tests; and an independent cryptographic review.
- **Recovery setup in a multi-member organization:** shares are created before the roster change
  that publishes the recovery recipient has its approvals. If the change is never approved, create
  the recovery key again.

## Licence

The toolkit in `sdk/` is licensed under [Apache-2.0](sdk/LICENSE), so other apps can build on it.
The Android app in `app/` is licensed under [GPL-3.0](app/LICENSE). Build files and documentation
are under Apache-2.0. See [LICENSE](LICENSE) for details, including third-party components.
