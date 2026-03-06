### Vinz Threat Analysis

> Threat model for the Vinz threshold cryptography library.
> Last updated: 2026-03-05.

---

## Scope

This analysis covers threats to the cryptographic protocol as implemented in the `@gotchoices/vinz` library. It assumes the caller is responsible for transport, storage, and access control. Threats arising purely from caller misuse (e.g., storing private state in a public database) are out of scope unless the library's design makes that misuse unreasonably easy.

---

## T1: Plaintext Share Distribution (Critical)

**Location:** `core-types.ts:17` (`EncryptedShare.encryptedShare: bigint`), `dkg-keyholder.ts:247-253`

Shares are distributed as raw bigint values. The field is named `encryptedShare` but the comment in `core-types.ts:18` says "Simulate encryption." If the transport layer does not provide confidentiality, an eavesdropper learns every share and can reconstruct the secret with `t` of them.

**Impact:** Full secret recovery by a passive network observer.

**Mitigation:** Encrypt each share to the recipient's public key (e.g., ECIES per-share using a pre-established recipient key) or require the caller to guarantee an encrypted channel. The current naming is misleading regardless.

---

## T2: XOR Stream Cipher with Key Repetition (High)

**Location:** `threshold.ts:70-72`, `threshold.ts:151-153`

The ECIES encryption derives a 32-byte key via `SHA-256(sharedPoint)` and XORs the message byte-by-byte with `encryptionKey[i % encryptionKey.length]`. For messages longer than 32 bytes the key repeats, creating a classic repeating-key XOR vulnerability.

While each encryption uses a fresh ephemeral key (so two ciphertexts don't share a keystream), a single ciphertext beyond 32 bytes has exploitable internal structure: known-plaintext at offset `k` reveals the key byte at `k % 32`, which decrypts every other byte at that position modulo 32.

**Impact:** Partial or full plaintext recovery for messages > 32 bytes if any portion of the plaintext is known or predictable.

**Mitigation:** Replace with a proper AEAD cipher (AES-256-GCM or ChaCha20-Poly1305) using the derived key. This also addresses T3.

---

## T3: No Ciphertext Authentication / Malleability (High)

**Location:** `threshold.ts:59-75`, `threshold.ts:137-155`

The ECIES scheme has no MAC or authentication tag. An attacker who can modify ciphertext in transit can flip arbitrary plaintext bits (XOR malleability). The recipient has no way to detect tampering.

Standard ECIES includes `HMAC-SHA256(macKey, ciphertext)` or uses an AEAD mode. Without it, Vinz encryption provides confidentiality (for messages <= 32 bytes) but not integrity.

**Impact:** Undetectable ciphertext modification. Attacker can flip known bit positions in the plaintext.

**Mitigation:** Add HMAC or switch to AEAD (see T2).

---

## T4: Rogue-Key Attack on Commitments (High)

**Location:** `dkg-keyholder.ts:211-231` (Phase 1)

In Feldman VSS, a malicious participant who observes all other participants' commitments before posting their own can choose their polynomial such that the composite public key corresponds to a private key they know. This is the "rogue-key" or "key cancellation" attack.

The current protocol has no ordering enforcement or proof-of-knowledge requirement. A malicious last-mover can dominate the composite key.

**Impact:** A single malicious participant can control the shared secret.

**Mitigation:** Require each participant to publish a Schnorr proof-of-knowledge of their secret `a_0` alongside their commitments, or use a commit-then-reveal scheme (hash commitments first, reveal after all hashes are collected).

---

## T5: No Session Binding on Shares (Medium)

**Location:** `core-types.ts:14-18`

`EncryptedShare` contains `sourceId`, `targetId`, and `encryptedShare` but no `termsHash`. A share from one DKG session could be replayed into a different session that happens to have the same participant IDs and indices.

**Impact:** Cross-session share injection could corrupt a DKG round.

**Mitigation:** Include `termsHash` in `EncryptedShare` and verify it during share verification.

---

## T6: Secret Polynomial Retained After Use (Medium)

**Location:** `dkg-keyholder.ts:254` (comment: "Optional: discard polynomial")

After Phase 2, the secret polynomial coefficients remain in `KeyholderPrivateState.polynomial`. The polynomial contains the participant's secret contribution `a_0`. If the caller's memory is compromised (core dump, swap file, heap inspection), the secret is exposed.

JavaScript cannot reliably zero memory (GC may copy objects), but explicitly setting `polynomial = null` after share distribution reduces the exposure window and signals intent.

**Impact:** Extended window for memory-based secret extraction.

**Mitigation:** Set `polynomial = null` after computing shares in Phase 2. Document that JavaScript runtimes cannot guarantee cryptographic memory erasure.

---

## T7: Side-Channel Timing on BigInt Operations (Medium)

**Location:** `helpers.ts:39-48` (`evaluatePolynomial`), `helpers.ts:52-90` (`lagrangeInterpolateAtZero`)

JavaScript `BigInt` arithmetic is not constant-time. Operations on secret values (polynomial coefficients, share values, Lagrange basis coefficients) may leak information through timing. While `@noble/secp256k1` takes care to use constant-time operations for curve math, the Vinz helper functions around it do not.

**Impact:** Timing side-channel leakage of secret material in environments where an attacker can measure execution time (shared hosting, co-located VMs).

**Mitigation:** For high-security deployments, move secret-dependent arithmetic to a constant-time implementation (WASM or native addon). Document this limitation for library consumers.

---

## T8: Composite Key Ignores Verification Failures (Medium)

**Location:** `threshold.ts:22-47` (`calculateCompositePublicKey`)

`calculateCompositePublicKey` sums all participants' constant-term commitments regardless of whether those participants passed verification. A participant whose shares failed verification (indicating they may be malicious) still contributes to the composite public key.

**Impact:** Malicious participant's contribution is baked into the public key even after detection, potentially rendering the key unusable or attacker-controlled.

**Mitigation:** Accept an optional list of verified participant IDs, or check `participantVerifications` and exclude participants who failed verification. At minimum, document this behavior.

---

## T9: Threshold of 1 Permitted (Low)

**Location:** `dkg-terms.ts:52`

`threshold >= 1` is the only lower-bound check. A threshold of 1 means any single participant can unilaterally reconstruct the secret, defeating the purpose of threshold cryptography.

**Impact:** Accidental misconfiguration eliminates threshold security.

**Mitigation:** Warn or require `threshold >= 2` by default. Allow `threshold = 1` only with an explicit opt-in flag.

---

## T10: No Replay Protection on Share Reveal (Low)

**Location:** `dkg-keyholder.ts:365-386` (`computeRevealShareUpdate`)

`computeRevealShareUpdate` is idempotent and produces the same output every time. There is no nonce, sequence number, or one-time-use flag. While the caller controls when reveals happen, the library provides no defense against replay at the protocol level.

**Impact:** A revealed share can be re-broadcast. In most architectures the caller's state layer handles idempotency, but the library offers no belt-and-suspenders protection.

**Mitigation:** Consider including a nonce or timestamp in the reveal payload. Low priority if the caller guarantees idempotent state application.

---

## T11: `@ts-ignore` Suppressing Type Safety (Low)

**Location:** `dkg-state.ts:47`

A `@ts-ignore` comment is used to initialize `verified: undefined` despite the type declaring `boolean | undefined`. This is harmless today but masks potential future type errors if the interface changes.

**Impact:** Reduced compile-time safety.

**Mitigation:** Remove the `@ts-ignore` — `undefined` is already assignable to `boolean | undefined`.

---

## Trust Boundaries

```
                    ┌─────────────────────────┐
                    │     Caller / Host        │
                    │  (transport, storage,    │
                    │   access control)        │
                    └────────┬────────────────┘
                             │
              ┌──────────────┼──────────────┐
              │              │              │
     ┌────────▼──┐   ┌──────▼────┐  ┌──────▼────┐
     │Participant │   │Participant│  │Participant│
     │  Private   │   │  Private  │  │  Private  │
     │  State     │   │  State    │  │  State    │
     └────────────┘   └───────────┘  └───────────┘
              │              │              │
              └──────────────┼──────────────┘
                             │
                    ┌────────▼────────┐
                    │  Shared / Public │
                    │     State        │
                    │  (commitments,   │
                    │   shares,        │
                    │   verifications) │
                    └─────────────────┘
```

**Trust boundary 1: Private state storage.** The library returns private state; the caller stores it. If storage is compromised, the participant's secret is exposed.

**Trust boundary 2: Public state transport.** The library returns public updates; the caller broadcasts them. If the transport is unauthenticated, shares can be injected or modified (see T5). If the transport lacks confidentiality, shares are exposed (see T1).

**Trust boundary 3: Ordering of public state.** The library assumes the caller presents a consistent state view. If the caller (or a compromised transport layer) presents stale or inconsistent state, participants may compute on wrong data.

---

## Summary by Severity

| Severity | Threats | Key Theme |
|----------|---------|-----------|
| Critical | T1 | Shares transmitted in plaintext |
| High | T2, T3, T4 | Weak cipher, no authentication, rogue-key |
| Medium | T5, T6, T7, T8 | Session binding, memory hygiene, timing, verification gaps |
| Low | T9, T10, T11 | Configuration, replay, type safety |
