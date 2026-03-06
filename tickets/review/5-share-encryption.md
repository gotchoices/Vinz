description: Encrypt distributed shares to recipient public keys using per-share ECIES
dependencies: @noble/ciphers, @noble/secp256k1
files: packages/vinz/src/share-crypto.ts (new), packages/vinz/src/core-types.ts, packages/vinz/src/dkg-terms.ts, packages/vinz/src/dkg-keyholder.ts, packages/vinz/src/helpers.ts, packages/vinz/src/index.ts, packages/vinz/test/vinz.spec.ts, docs/vinz.md, packages/vinz/README.md
----

## Summary

Shares were previously distributed as raw bigint values with a comment "Simulate encryption." This ticket implemented per-share ECIES encryption so each share is encrypted to the recipient's secp256k1 public key before distribution.

## What Was Built

### New Module: `share-crypto.ts`
- `encryptShare(shareValue, recipientPublicKey)` — ECIES encrypt a bigint share to a recipient's compressed secp256k1 public key. Wire format: ephemeralPubKey (33) || ciphertext+tag (48) = 81 bytes. Uses fresh ephemeral key per encryption, ChaCha20-Poly1305 AEAD with zero nonce (safe due to ephemeral key freshness).
- `decryptShare(ciphertext, recipientPrivateKey)` — ECIES decrypt, validates output is in valid scalar range (0 < value < CURVE.n).

### Type Changes
- `DKGTerms`: added `participantPublicKeys: Record<string, Uint8Array>` — maps participant ID to compressed secp256k1 public key for share encryption. Covered by terms hash.
- `EncryptedShare.encryptedShare`: changed from `bigint` to `Uint8Array` (81-byte ECIES ciphertext)
- `KeyholderPrivateState`: added `shareDecryptionKey: Uint8Array` — private key for decrypting received shares
- `createDKGTerms` signature: now accepts `DKGParticipant[]` (id + sharePublicKey) instead of string[] — validates each key is a valid secp256k1 point
- `genDKGTerms` return type: now returns `{ deal: DKGDeal; sharePrivateKeys: Record<string, Uint8Array> }` — auto-generates keypairs for testing
- `initializeKeyholderPrivateState`: new third parameter `shareDecryptionKey` — validated against registered public key
- `computeKeyholderUpdate`: now `async` (due to ECIES encrypt/decrypt operations)

### Helper Addition
- `bytesToBigint(bytes)` in `helpers.ts` — inverse of `bigintToBytes`

### Core Logic Changes (dkg-keyholder.ts)
- PostShares: encrypts each share to recipient's public key from `deal.terms.participantPublicKeys`
- VerifyShares: checks termsHash, decrypts share ciphertext, then runs Feldman VSS verification
- `verifyReceivedShare` now accepts decrypted `bigint` directly instead of `EncryptedShare`

## Testing

70 tests pass (all existing + new). Key test scenarios:

### share-crypto.ts unit tests
- Round-trip: encrypt/decrypt recovers same bigint
- Decrypt with wrong private key throws
- Corrupted ciphertext bytes throws
- Corrupted ephemeral pubkey throws
- Truncated ciphertext throws with length error
- Edge values: share value 1 and CURVE.n - 1 round-trip correctly
- PostShares payload contains Uint8Array shares of length 81

### Integration (updated existing tests)
- End-to-end DKG succeeds with encrypted shares (3/5, 1/3, 4/4, 1/1, 20/10)
- Corrupted ciphertext fails verification (replaces old `+ 1n` corruption tests)
- Mismatched termsHash rejected before decryption
- Multiple corrupted shares detected

### DKGTerms tests
- createDKGTerms with participant public keys succeeds
- Invalid public key (not on curve) throws
- Different keys produce different terms hash
- genDKGTerms returns matching keypairs

## Usage

```typescript
// Create participants with share encryption keys
const participants: DKGParticipant[] = ids.map(id => ({
  id,
  sharePublicKey: Point.fromPrivateKey(myPrivateKey).toRawBytes(true)
}));
const deal = await createDKGTerms(threshold, participants);

// Initialize with share decryption key
const state = initializeKeyholderPrivateState(myId, deal, mySharePrivateKey);

// computeKeyholderUpdate is now async
const result = await computeKeyholderUpdate(state, deal, stateView);
```
