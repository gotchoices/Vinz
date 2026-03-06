description: Encrypt distributed shares to recipient public keys using per-share ECIES
dependencies: @noble/ciphers, @noble/secp256k1
files: packages/vinz/src/share-crypto.ts, packages/vinz/src/core-types.ts, packages/vinz/src/dkg-terms.ts, packages/vinz/src/dkg-keyholder.ts, packages/vinz/src/helpers.ts, packages/vinz/src/index.ts, packages/vinz/test/vinz.spec.ts, docs/vinz.md, packages/vinz/README.md
----

## What Was Built

Per-share ECIES encryption so each DKG share is encrypted to the recipient's secp256k1 public key before distribution.

### Key Components
- **`share-crypto.ts`**: `encryptShare` / `decryptShare` — ECIES with ChaCha20-Poly1305 AEAD. Wire format: ephemeralPubKey (33) || ciphertext+tag (48) = 81 bytes. Fresh ephemeral key per encryption; zero nonce safe by construction.
- **`DKGTerms.participantPublicKeys`**: Maps participant ID to compressed secp256k1 public key. Included in terms hash to prevent key substitution.
- **`EncryptedShare.encryptedShare`**: Changed from `bigint` to `Uint8Array` (81-byte ciphertext).
- **`KeyholderPrivateState.shareDecryptionKey`**: Private key for decrypting received shares, validated against registered public key on init.
- **`createDKGTerms`**: Now accepts `DKGParticipant[]` (id + sharePublicKey), validates keys are valid secp256k1 points.
- **`computeKeyholderUpdate`**: Now `async` due to ECIES encrypt/decrypt.
- **`bytesToBigint`** in helpers.ts: Inverse of `bigintToBytes`.

## Review Notes

- 77 tests pass, build clean
- Code is modular: share-crypto.ts is a self-contained module with clear interface
- No DRY violations; encryption logic isolated from protocol logic
- Public key validation is thorough (on-curve check, not point-at-infinity)
- Private key ↔ public key consistency validated at init time
- Terms hash includes public keys, preventing key substitution attacks
- Edge cases tested (value 1, CURVE.n-1, wrong key, corrupted bytes, truncated input)
- README.md updated during review to fix stale `DKGIdentifier` references and outdated function signatures
- docs/vinz.md was already up-to-date with share encryption details

## Testing

77 tests pass. Key scenarios:
- Round-trip encrypt/decrypt, wrong key rejection, corrupted ciphertext/ephemeral key/truncation
- Edge values (1, CURVE.n-1)
- PostShares payload produces 81-byte Uint8Array shares
- E2E DKG with encrypted shares across all configurations (3/5, 1/3, 4/4, 1/1, 20/10)
- Corrupted ciphertext fails verification; mismatched termsHash rejected before decryption
- Invalid public key rejected at terms creation; key mismatch rejected at init

## Usage

```typescript
const participants: DKGParticipant[] = ids.map(id => ({
  id,
  sharePublicKey: Point.fromPrivateKey(myPrivateKey).toRawBytes(true)
}));
const deal = await createDKGTerms(threshold, participants);
const state = initializeKeyholderPrivateState(myId, deal, mySharePrivateKey);
const result = await computeKeyholderUpdate(state, deal, stateView);
```
