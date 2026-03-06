### Vinz

> Vinz Clortho — The Keymaster.
> Threshold cryptography over secp256k1, built on Feldman's Verifiable Secret Sharing.

Published as `@gotchoices/vinz`. Part of the Optimystic / Sereus ecosystem.

---

## Design Philosophy

Vinz is a **stateless, pure-functional** library. Every function takes state in and returns new state out — no side effects, no internal mutation, no singletons. The caller owns all storage and transport concerns. This makes Vinz embeddable in any architecture: a centralized server orchestrating participants, a peer-to-peer mesh, a blockchain smart contract, or a browser tab.

The library decomposes into six modules, each with a single responsibility:

| Module | Role |
|---|---|
| `core-types` | Shared value types (commitments, shares, revealed shares) |
| `dkg-terms` | DKG parameter creation and deterministic hashing |
| `dkg-state` | Public state interfaces and initialization helpers |
| `dkg-actions` | Action/update discriminated unions for the protocol state machine |
| `dkg-keyholder` | Per-participant DKG computation (the core algorithm) |
| `share-crypto` | Per-share ECIES encryption/decryption (ChaCha20-Poly1305) |
| `threshold` | Post-DKG operations: encryption, reconstruction, decryption |

---

## State Architecture

Vinz separates state into three tiers, each with distinct ownership and visibility:

### DKGDeal (Immutable Parameters)

Created once via `createDKGTerms`. Contains the participant list, threshold, per-participant share encryption public keys, and a deterministic SHA-256 hash of those parameters. The hash acts as a session identifier — every piece of state references it for consistency checks.

```
DKGDeal
├── terms: DKGTerms { threshold, participantIds[], participantPublicKeys: Record<id, Uint8Array> }
└── termsHash: string (base64url of SHA-256)
```

Each participant registers a compressed secp256k1 public key for receiving encrypted shares. These keys are included in the terms hash, preventing public key substitution attacks.

### Public State (DKGStateView)

A read-only aggregate that the caller assembles from whatever storage layer they use. Each participant reads this view; the library never writes to it directly. Instead, functions return `publicUpdate` objects that the caller applies.

```
DKGStateView
├── deal: DKGDeal
├── participantContributions: Record<id, ParticipantContributionState>
│   ├── commitments?: KeyholderCommitments    ← Phase 1 output
│   └── distributedShares?: EncryptedShare[]  ← Phase 2 output (ECIES encrypted)
├── participantVerifications: Record<id, ParticipantVerificationState>
│   ├── verified?: boolean                    ← Phase 3 output
│   └── reason?: string
└── commonState: CommonDKGState
    ├── compositePublicKey?: Uint8Array        ← Phase 4 output
    └── revealedSharesForDecryption: Record<id, RevealedShare>
```

### Private State (KeyholderPrivateState)

Each participant holds their own private state, opaque to others. The caller is responsible for secure storage.

```
KeyholderPrivateState
├── id: string                              (user-provided identifier)
├── idNum: bigint                           (1-based index, derived from sorted position)
├── termsHash: string                       (consistency anchor)
├── shareDecryptionKey: Uint8Array          (private key for decrypting received shares)
├── polynomial: bigint[] | null             (secret coefficients, set in Phase 1)
├── verifiedReceivedShares: Map | null      (sourceId → share value, set in Phase 3)
├── computedFinalShare: FinalShareData | null (S_j, set in Phase 3)
└── error: string | null                    (fatal error sentinel)
```

### State Flow

Every round follows the same pattern:

```
Caller provides:  privateState + DKGStateView + DKGDeal
                         │
                         ▼
              computeKeyholderUpdate()
                         │
                         ▼
Function returns: { publicUpdate, nextPrivateState, reason }
                         │
              ┌──────────┴──────────┐
              ▼                     ▼
    Caller broadcasts         Caller stores
    publicUpdate to           nextPrivateState
    shared state              securely
```

The library never reaches into shared state to write. It never persists private state. It computes and returns — the caller does everything else.

---

## Protocol Phases

The DKG protocol proceeds through three mandatory phases per participant, a global fourth phase, and an optional post-DKG reveal/reconstruct flow.

### Phase 1: Post Commitments

Each participant generates a random polynomial of degree `t-1` over the secp256k1 scalar field. The constant term `a₀` is their secret contribution to the eventual shared private key.

They publish **commitments** — the polynomial coefficients multiplied by the curve generator:

```
C_k = G · a_k    for k = 0, 1, ..., t-1
```

These commitments are public. They reveal nothing about the coefficients themselves (discrete log hardness) but allow anyone to verify shares later.

Each participant also attaches a **Schnorr proof-of-knowledge** for the discrete log of `C₀`, their constant-term commitment. This mitigates the **rogue-key attack** (a.k.a. key cancellation) where a malicious participant who posts commitments last could craft their polynomial to cancel others' contributions. The proof is a non-interactive Schnorr identification proof via Fiat-Shamir:

```
R = G · k                           (random nonce point)
e = SHA-256(C₀_compressed ‖ R_compressed) mod n
s = (k - e · a₀) mod n
proof = { R, s }
```

Verification checks `G · s + C₀ · e == R`. All proofs are verified in Phase 3 before share verification proceeds.

**Trigger:** `myContribution.commitments` is absent.

### Phase 2: Post Shares

Once all participants have posted commitments, each participant evaluates their polynomial at every other participant's index:

```
s_ij = P_i(j) mod n    for each participant j
```

Each share value is encrypted to the recipient's public key using per-share ECIES (ephemeral key + ChaCha20-Poly1305 AEAD). The ciphertext is 81 bytes: 33 (ephemeral pubkey) + 48 (32 plaintext + 16 AEAD tag). Shares also carry a `termsHash` field for session binding.

**Trigger:** All commitments present, own shares not yet posted.

### Phase 3: Verify Shares

Once all shares are posted, each participant first checks the `termsHash` on each received share (session binding), then decrypts the ECIES ciphertext using their share decryption key. The decrypted share `s_ij` from participant `i` is verified by recipient `j`:

```
G · s_ij  =?=  Σ_{k=0}^{t-1} C_{ik} · j^k
```

This works because of the homomorphic property of elliptic curve scalar multiplication. If the equation holds, the share is consistent with the published commitments. If any share fails, the participant records verification failure.

On success, the participant computes their **final share**:

```
S_j = Σ_i s_ij  mod n
```

This is the participant's piece of the shared secret. No single participant knows the full secret `P(0) = Σ_i a_{i,0}`.

**Trigger:** All shares present, own verification not yet recorded.

### Phase 4: Composite Public Key

A global operation — any observer with access to the state view can compute the composite public key by summing the constant-term commitments:

```
PK = Σ_i C_{i,0} = G · Σ_i a_{i,0} = G · P(0)
```

This is the public key corresponding to the shared secret that no single participant holds.

**Invoked directly** via `calculateCompositePublicKey(stateView)` — not part of the per-participant state machine.

### Post-DKG: Reveal and Reconstruct

When decryption is needed, at least `t` participants reveal their final shares via `computeRevealShareUpdate`. The shared secret is then reconstructed using Lagrange interpolation at zero:

```
P(0) = Σ_i S_i · L_i(0)

where L_i(0) = Π_{j≠i} (-x_j) / (x_i - x_j)  mod n
```

The reconstructed value is the private key corresponding to `PK`.

---

## Encryption Scheme

Vinz implements ECIES with ChaCha20-Poly1305 AEAD (Authenticated Encryption with Associated Data) for threshold encryption.

### Wire Format

```
ephemeralPubKey (33 bytes, compressed) || nonce (12 bytes) || ciphertext + tag (N + 16 bytes)
```

Total overhead per message: 61 bytes (33 + 12 + 16).

### Encrypt

1. Generate an ephemeral keypair `(e, E = G·e)`
2. Compute shared point `S = PK · e` (ECDH with composite public key)
3. Derive 32-byte encryption key `K = SHA-256(S_compressed)`
4. Encrypt the message with `ChaCha20-Poly1305(K, nonce=0)` — produces ciphertext + 16-byte authentication tag
5. Output `E_compressed ‖ nonce ‖ ciphertext+tag`

The nonce is 12 zero bytes. This is safe because each encryption generates a fresh ephemeral keypair, so the derived key `K` is unique per ciphertext — a `(key, nonce)` pair is never reused.

### Decrypt

1. Reconstruct the private key `sk` from `t` revealed shares (Lagrange interpolation)
2. Validate minimum ciphertext length (61 bytes)
3. Parse ephemeral public key `E` (33 bytes), nonce (12 bytes), and sealed ciphertext+tag
4. Compute shared point `S = E · sk`
5. Derive decryption key `K = SHA-256(S_compressed)`
6. Decrypt and authenticate with `ChaCha20-Poly1305(K, nonce)` — throws on tag mismatch

### Security Properties

- **Confidentiality**: ChaCha20 stream cipher (256-bit key)
- **Authentication**: Poly1305 MAC detects any ciphertext tampering, including bit-flips and truncation
- **ECDH assumption**: without `sk`, an attacker cannot compute `S` from `E` and `PK` alone
- **Cipher library**: `@noble/ciphers` — pure JS, audited, same ecosystem as `@noble/secp256k1`

---

## Cryptographic Foundation

### Curve: secp256k1

- **Field:** `y² = x³ + 7` over `F_p`
- **Order (n):** `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141`
- **Generator (G):** Standard base point
- **Library:** `@noble/secp256k1` (audited, pure JS, no native dependencies)

### Hash: SHA-256

- **Library:** `multiformats/hashes/sha2`
- **Usage:** Terms hashing (deterministic session IDs), ECIES key derivation

### Why Feldman VSS

Feldman VSS provides three properties that basic Shamir's Secret Sharing lacks:

1. **Verifiability** — participants can detect malicious shares without revealing the secret
2. **Composite public key** — the scheme naturally yields a public key for the shared secret
3. **No trusted dealer** — every participant contributes; the secret emerges from their combined polynomials

### Known Limitations

#### BigInt Timing Side-Channel (T7)

The helper functions `evaluatePolynomial` and `lagrangeInterpolateAtZero` in `helpers.ts` perform modular arithmetic on secret values using JavaScript `BigInt`. BigInt operations are **not constant-time** — execution duration can vary with operand magnitude. The `etc.invert` function from `@noble/secp256k1` (extended Euclidean GCD) is also explicitly non-constant-time.

This means an attacker who can measure precise timing of these function calls could theoretically extract information about secret polynomial coefficients or share values.

**Practical risk assessment:**

- JavaScript runtimes introduce substantial timing noise from JIT compilation, garbage collection, and event-loop scheduling, making fine-grained timing measurements unreliable.
- Vinz's secret-handling functions are called infrequently (once per DKG phase, once at reconstruction) — not in tight loops where statistical averaging could filter out noise.
- The attacker would need local or co-located process access with high-resolution timers to mount this attack.

**Why not mitigate in code:**

- `@noble/secp256k1` does not export constant-time modular arithmetic. Its `etc.mod` and `etc.invert` use standard BigInt under the hood.
- A constant-time implementation would require WASM or a native module, which would break Vinz's pure-JS cross-platform design (browser, Node, React Native, Deno).
- The cost/benefit does not justify the added complexity and platform constraints for Vinz's expected deployment contexts.

**Recommendation for high-security deployments:** If timing side-channels are a concern for your threat model, run Vinz operations in an isolated process without shared-tenancy timing exposure, or contribute a WASM-backed arithmetic layer.

### Post-Quantum Considerations

Feldman VSS over secp256k1 is not post-quantum secure. Lattice-based alternatives (e.g., CRYSTALS-Kyber) do not support the homomorphic properties that make VSS verification work. Practical post-quantum threshold schemes remain an active research area. Vinz is designed so the cryptographic primitives are isolated in `helpers.ts` and `@noble/secp256k1`, making future curve/scheme substitution tractable.

---

## Module Dependency Graph

```
index.ts (barrel)
  ├── core-types.ts ◄──────────────── leaf (no imports)
  ├── helpers.ts ◄─────────────────── leaf (@noble/secp256k1, multiformats)
  ├── share-crypto.ts ◄── helpers, @noble/secp256k1, @noble/ciphers
  ├── dkg-terms.ts ◄──── helpers, @noble/secp256k1
  ├── dkg-actions.ts ◄── core-types
  ├── dkg-state.ts ◄──── dkg-terms, core-types
  ├── dkg-keyholder.ts ◄ dkg-terms, dkg-state, dkg-actions, core-types, helpers, share-crypto
  └── threshold.ts ◄──── dkg-state, core-types, helpers, @noble/secp256k1, @noble/ciphers, uint8arrays
```

`dkg-keyholder` is the most connected module — it orchestrates the protocol. `share-crypto` handles per-share ECIES encryption/decryption. `threshold` is independent of the keyholder logic; it only needs the final state and the math primitives.

---

## Cross-Platform Design

Vinz has no Node.js-specific dependencies. All cryptographic operations use:

- `@noble/secp256k1` — pure JavaScript, works in browsers, Node, React Native, Deno
- `@noble/ciphers` — ChaCha20-Poly1305 AEAD, same pure JS ecosystem
- `multiformats` — universal codec library
- `uint8arrays` — platform-agnostic byte manipulation
- `TextEncoder`/`TextDecoder` — available in all modern runtimes

No `Buffer`, no `crypto` module, no filesystem access, no network calls.

---

## Error Handling

Vinz does not use exceptions for control flow. The error model varies by severity:

| Severity | Mechanism | Example |
|---|---|---|
| **Fatal** | `KeyholderPrivateState.error` set, `nextPrivateState` returned as `null` | Terms hash mismatch, participant not in terms |
| **Verification failure** | `publicUpdate.payload.verified = false` with `reason` | Share doesn't match commitment |
| **Precondition not met** | `publicUpdate: null`, state unchanged, `reason` returned | Waiting for all shares |
| **Invalid input** | Thrown `Error` | Invalid threshold, empty participant list, bad private key |
| **Warning** | `console.warn` | `threshold=1` — any single participant can reconstruct the secret |

Once a keyholder enters an error state (`error !== null`), all subsequent calls return immediately with no update. The error is terminal for that participant in that DKG session.

---

## API Summary

### Setup

| Function | Purpose |
|---|---|
| `createDKGTerms(threshold, participants)` | Create a sealed deal from participant descriptors (id + share public key) |
| `genDKGTerms(n, threshold)` | Generate a deal with auto-numbered participants and keypairs |
| `initializeKeyholderPrivateState(id, deal, shareDecryptionKey)` | Create initial private state for a participant |
| `initParticipantContributionState(hash, id)` | Initialize empty contribution state |
| `initParticipantVerificationState(hash, id)` | Initialize empty verification state |
| `initCommonDKGState(hash)` | Initialize empty common state |

### DKG Protocol

| Function | Purpose |
|---|---|
| `determineKeyholderAction(id, deal, view)` | Inspect state, return what action is needed |
| `computeKeyholderUpdate(private, deal, view)` | Execute the next protocol step |

### Post-DKG

| Function | Purpose |
|---|---|
| `calculateCompositePublicKey(view)` | Sum commitments to derive the shared public key |
| `computeRevealShareUpdate(private)` | Prepare a participant's share for revelation |
| `getFinalShareData(private)` | Extract computed final share from private state |
| `getSharesForReveal(shares, ids, threshold)` | Format shares for reconstruction |
| `reconstructPrivateKey(shares, threshold)` | Lagrange interpolation to recover the secret |
| `encryptData(message, pubkey)` | ECIES encryption with composite public key |
| `decryptDataWithReconstructedKey(data, privkey)` | ECIES decryption with reconstructed key |

### Share Encryption

| Function | Purpose |
|---|---|
| `encryptShare(shareValue, recipientPublicKey)` | ECIES encrypt a share value to a recipient's public key |
| `decryptShare(ciphertext, recipientPrivateKey)` | ECIES decrypt a share ciphertext |

### Helpers (also exported)

| Function | Purpose |
|---|---|
| `bigintToBytes(num, bytes?)` | Fixed-size big-endian serialization |
| `bytesToBigint(bytes)` | Deserialize big-endian bytes to bigint |
| `hashBytes(...items)` | SHA-256 of concatenated byte arrays |
| `ensureValidPrivateKey(key)` | Validate a 32-byte secp256k1 scalar |
| `evaluatePolynomial(coeffs, x, n?)` | Modular polynomial evaluation |
| `lagrangeInterpolateAtZero(points, n?)` | Reconstruct `P(0)` from `t` points |
| `generateSchnorrPoK(secret, commitment)` | Generate Schnorr proof-of-knowledge for a commitment |
| `verifySchnorrPoK(commitment, proof)` | Verify a Schnorr proof-of-knowledge |
