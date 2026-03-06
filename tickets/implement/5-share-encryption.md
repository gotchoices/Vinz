description: Encrypt distributed shares to recipient public keys using per-share ECIES
dependencies: @noble/ciphers (shared with 5-ecies-aead-encryption ticket)
files: packages/vinz/src/core-types.ts, packages/vinz/src/dkg-keyholder.ts, packages/vinz/src/dkg-actions.ts, packages/vinz/src/dkg-terms.ts, packages/vinz/src/dkg-state.ts, packages/vinz/src/helpers.ts, packages/vinz/src/share-crypto.ts (new), packages/vinz/src/index.ts, packages/vinz/test/vinz.spec.ts, docs/vinz.md, packages/vinz/README.md
----

## Context

Shares are distributed as raw bigint values (`EncryptedShare.encryptedShare`). The field says "encrypted" but `core-types.ts:17` comments "Simulate encryption." A passive transport observer can collect all shares and reconstruct the secret (threat T1).

**Decision: Option A — Per-share ECIES encryption.** Each participant provides a long-term secp256k1 public key for receiving shares. The sender encrypts each share value to the recipient's public key using ECIES with ChaCha20-Poly1305 AEAD. This is self-contained and doesn't depend on transport-layer confidentiality.

Also subsumes the `termsHash` addition from `tickets/plan/3-session-binding-on-shares.md` since it's a natural part of the encrypted share format.

## Design

### Participant Public Keys in DKGTerms

Each participant registers a secp256k1 public key (compressed, 33 bytes) for receiving encrypted shares. These keys are included in `DKGTerms` and covered by the terms hash, preventing public key substitution attacks.

```
DKGTerms {
  threshold: number;
  participantIds: string[];
  participantPublicKeys: Record<string, Uint8Array>;  // id -> compressed secp256k1 pubkey
}
```

`createDKGTerms` accepts participants as `{ id: string; sharePublicKey: Uint8Array }[]`. Validates that each public key is a valid secp256k1 point. The `calculateTermsHash` includes the public keys (sorted by participant ID) in the hash input.

`genDKGTerms` (test helper) auto-generates keypairs and returns both the deal and the private keys: `Promise<{ deal: DKGDeal; sharePrivateKeys: Record<string, Uint8Array> }>`.

### Keyholder Private State

Add `shareDecryptionKey: Uint8Array` to `KeyholderPrivateState` — the private key corresponding to the participant's entry in `participantPublicKeys`. Provided by the caller during `initializeKeyholderPrivateState(id, deal, shareDecryptionKey)`. Validated against the deal's public key for this participant.

### EncryptedShare Type

```
EncryptedShare {
  sourceId: string;
  targetId: string;
  termsHash: string;                // session binding (closes T5)
  encryptedShare: Uint8Array;       // ECIES ciphertext (was: bigint)
}
```

### New Module: share-crypto.ts

Single-responsibility module for share-level ECIES operations. Uses `@noble/secp256k1` for ECDH and `@noble/ciphers/chacha` for ChaCha20-Poly1305.

```
encryptShare(shareValue: bigint, recipientPublicKey: Uint8Array): Uint8Array
decryptShare(ciphertext: Uint8Array, recipientPrivateKey: Uint8Array): bigint
```

**ECIES scheme for a single share:**

Encrypt:
1. Generate ephemeral secp256k1 keypair `(e, E = G*e)`
2. ECDH: `sharedPoint = recipientPubKey * e`
3. Key derivation: `K = SHA-256(sharedPoint_compressed)`
4. Serialize share: `plaintext = bigintToBytes(shareValue, 32)` (fixed 32 bytes)
5. AEAD encrypt: `ct = chacha20poly1305(K, nonce=0x000...0).encrypt(plaintext)`
6. Output: `E_compressed(33) || ct(32+16=48)` = **81 bytes**

Zero nonce is safe because the ephemeral key is fresh per encryption, guaranteeing a unique (key, nonce) pair.

Decrypt:
1. Parse: `E = ciphertext[0..33]`, `ct = ciphertext[33..]`
2. ECDH: `sharedPoint = E * recipientPrivateKey`
3. Key derivation: `K = SHA-256(sharedPoint_compressed)`
4. AEAD decrypt: `plaintext = chacha20poly1305(K, nonce=0x000...0).decrypt(ct)`
5. Deserialize: `shareValue = bytesToBigint(plaintext)`
6. Validate: ensure `0 < shareValue < CURVE.n`

### Share Distribution (Phase 2 in dkg-keyholder.ts)

In the `PostShares` case of `computeKeyholderUpdate`:
- For each target participant, look up `deal.terms.participantPublicKeys[targetId]`
- Call `encryptShare(shareValue, recipientPublicKey)`
- Include `deal.termsHash` in the `EncryptedShare`

### Share Verification (Phase 3 in dkg-keyholder.ts)

In the `VerifyShares` case of `computeKeyholderUpdate`:
- Before the existing commitment check, verify `receivedShare.termsHash === deal.termsHash`
- Call `decryptShare(receivedShare.encryptedShare, privateState.shareDecryptionKey)` to recover the bigint value
- Then run the existing Feldman VSS verification against commitments
- If decryption fails (AEAD tag mismatch, invalid point, etc.), report verification failure with reason

### Module Dependency Update

```
share-crypto.ts <-- helpers.ts, @noble/secp256k1, @noble/ciphers
dkg-keyholder.ts <-- ... + share-crypto.ts
```

### Impact on Existing Code

- `EncryptedShare.encryptedShare`: `bigint` → `Uint8Array` — affects all consumers
- `DKGTerms`: adds `participantPublicKeys` field — affects creation, hashing, all consumers
- `KeyholderPrivateState`: adds `shareDecryptionKey` field — affects initialization
- `createDKGTerms` signature changes — accepts participant objects with keys
- `genDKGTerms` return type changes — includes private keys
- `initializeKeyholderPrivateState` signature changes — accepts decryption key
- `verifyReceivedShare` in dkg-keyholder.ts — decrypts before verifying
- Test helpers and all tests that touch shares need updating
- `helpers.ts`: add `bytesToBigint` if not already present

## Key Tests

### share-crypto.ts unit tests
- Round-trip: encrypt share value, decrypt, recover same bigint
- Decrypt with wrong private key → throws (AEAD tag failure)
- Corrupted ciphertext (flip byte in AEAD portion) → throws
- Corrupted ephemeral pubkey → throws
- Truncated ciphertext → throws
- Share value 1 (minimum valid) → round-trips
- Share value CURVE.n - 1 (maximum valid) → round-trips

### Integration tests (dkg-keyholder.ts)
- End-to-end DKG succeeds with encrypted shares
- Verification succeeds: encrypted shares decrypt and match commitments
- Verification fails: corrupted encrypted share fails decryption/verification
- Share with mismatched termsHash is rejected before commitment check
- encryptedShare field is Uint8Array, not bigint, in the PostShares payload

### DKGTerms tests
- createDKGTerms with participant public keys succeeds
- Invalid public key (not on curve) throws
- Missing public key for a participant throws
- Terms hash changes when public keys change (different keys → different hash)

## TODO

### Phase 1: Dependencies and share-crypto module
- [ ] Add `@noble/ciphers` to `packages/vinz/package.json` (if not already added by ECIES-AEAD ticket) and `yarn install`
- [ ] Add `bytesToBigint` helper to `helpers.ts` (inverse of `bigintToBytes`)
- [ ] Create `packages/vinz/src/share-crypto.ts` with `encryptShare` and `decryptShare` functions
- [ ] Export from `index.ts`

### Phase 2: Type and interface updates
- [ ] Update `DKGTerms` in `dkg-terms.ts`: add `participantPublicKeys: Record<string, Uint8Array>`
- [ ] Update `calculateTermsHash` to include public keys in hash
- [ ] Update `createDKGTerms` signature to accept `{ id: string; sharePublicKey: Uint8Array }[]`; validate public keys
- [ ] Update `genDKGTerms` to generate keypairs and return `{ deal: DKGDeal; sharePrivateKeys: Record<string, Uint8Array> }`
- [ ] Update `EncryptedShare` in `core-types.ts`: `encryptedShare: bigint` → `encryptedShare: Uint8Array`, add `termsHash: string`
- [ ] Update `KeyholderPrivateState` in `dkg-keyholder.ts`: add `shareDecryptionKey: Uint8Array`
- [ ] Update `initializeKeyholderPrivateState` to accept and validate `shareDecryptionKey`

### Phase 3: Core logic updates in dkg-keyholder.ts
- [ ] Update `PostShares` case in `computeKeyholderUpdate`: encrypt each share using `encryptShare` and include `termsHash`
- [ ] Update `VerifyShares` case: check `termsHash` match, then `decryptShare` before commitment verification
- [ ] Update `verifyReceivedShare` internal helper to accept the decrypted bigint value (or fold decryption into the caller)

### Phase 4: Test updates
- [ ] Add unit tests for `share-crypto.ts` (round-trip, wrong key, corrupted ciphertext, edge values)
- [ ] Update all existing tests in `vinz.spec.ts` for new types and signatures
- [ ] Add test: share with mismatched termsHash is rejected
- [ ] Add test: encrypted share in PostShares payload is Uint8Array
- [ ] Verify end-to-end DKG + encrypt/decrypt still works
- [ ] Ensure build and all tests pass

### Phase 5: Documentation
- [ ] Update `docs/vinz.md`: State Architecture (EncryptedShare, DKGTerms, KeyholderPrivateState), Protocol Phase 2 description, module dependency graph
- [ ] Update `packages/vinz/README.md`: mention share encryption, update type descriptions
- [ ] Note: `tickets/plan/3-session-binding-on-shares.md` is subsumed by this ticket's termsHash addition — transition it to complete or remove the termsHash TODO from it
