description: Replace XOR cipher with ChaCha20-Poly1305 AEAD in ECIES encryption
dependencies: @noble/ciphers
files: packages/vinz/src/threshold.ts, packages/vinz/package.json, packages/vinz/test/vinz.spec.ts, docs/vinz.md
----

## What Was Built

Replaced the repeating-key XOR cipher in ECIES encryption with ChaCha20-Poly1305 AEAD (`@noble/ciphers`), fixing:
- **T2**: Messages > 32 bytes no longer vulnerable to known-plaintext attacks (XOR key repetition eliminated)
- **T3**: Ciphertext is now authenticated — bit-flipping and truncation are detected and rejected

### Wire Format

```
ephemeralPubKey (33 bytes) || nonce (12 bytes, zero) || ciphertext + tag (N + 16 bytes)
```

Total overhead: 61 bytes (up from 33). Zero nonce is safe because each encryption uses a fresh ephemeral keypair, ensuring unique derived keys.

### Key Changes

- `packages/vinz/src/threshold.ts` — `encryptData` and `decryptDataWithReconstructedKey` now use `chacha20poly1305` from `@noble/ciphers/chacha.js`. Decrypt validates minimum ciphertext length (61 bytes) and throws on AEAD tag failure.
- `packages/vinz/package.json` — Added `@noble/ciphers` dependency
- `docs/vinz.md` — Updated Encryption Scheme section with new wire format, AEAD details, and security properties

### Function Signatures

Unchanged — `encryptData(message, compositePublicKey)` and `decryptDataWithReconstructedKey(encryptedData, reconstructedPrivateKey)` have identical signatures. Only internal encoding changed.

## Testing

### Round-trip tests (6 tests)
- Empty message (0 bytes), 1-byte, 31-byte, 32-byte (key-size boundary), 33-byte (over key-size), 1000-byte (large)

### Tampering tests (4 tests)
- Corrupted ciphertext bytes — throws
- Corrupted ephemeral public key — throws (shared secret differs, AEAD tag fails)
- Corrupted AEAD tag — throws
- Truncated ciphertext — throws

### Minimum length validation (1 test)
- Ciphertext < 61 bytes — throws with "too short" message

### Integration
- All 48 pre-existing tests continue to pass (including end-to-end DKG encrypt/decrypt)
- 2 existing tests updated: empty message length assertion (33→61), wrong-key test now expects rejection instead of wrong plaintext
- Total: 59 passing tests
