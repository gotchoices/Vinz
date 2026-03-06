description: Replace XOR cipher with ChaCha20-Poly1305 AEAD in ECIES encryption
dependencies: @noble/ciphers (new dependency)
files: packages/vinz/src/threshold.ts, packages/vinz/src/helpers.ts, packages/vinz/package.json, packages/vinz/test/vinz.spec.ts, docs/vinz.md
----

## Context

The ECIES encryption in `threshold.ts` uses repeating-key XOR of SHA-256(sharedPoint), which has two vulnerabilities:
- **T2**: For messages > 32 bytes the 32-byte key repeats, enabling known-plaintext attacks
- **T3**: No ciphertext authentication — bit-flipping attacks are undetectable

## Design

### AEAD Primitive

Use `chacha20poly1305` from `@noble/ciphers/chacha` (pure JS, audited, same ecosystem as `@noble/secp256k1`). Chosen over WebCrypto AES-GCM because:
- Pure JS, works in browser/Node/React Native without polyfills
- Synchronous API (no forced async)
- Faster in pure JS than software AES-GCM
- Same `@noble` family already used in the project

### Wire Format

```
ephemeralPubKey (33 bytes, compressed) || nonce (12 bytes) || ciphertext+tag
```

Where `ciphertext+tag` is the output of `chacha20poly1305(key, nonce).encrypt(plaintext)` — the tag (16 bytes) is appended by the cipher automatically.

Total overhead: 33 + 12 + 16 = 61 bytes (vs current 33 bytes).

### Key Derivation

Unchanged: `K = SHA-256(sharedPoint_compressed)` — produces the 32-byte key.

### Nonce

Use a 12-byte zero nonce. This is safe because each encryption generates a fresh ephemeral keypair, so the derived key `K` is unique per ciphertext. A (key, nonce) pair is never reused. The nonce is still included in the wire format for self-description and forward compatibility.

### Function Signatures

`encryptData` and `decryptDataWithReconstructedKey` signatures remain unchanged. Only the internal encoding changes. No backwards compatibility with old XOR format is needed (per AGENTS.md: "Don't worry about backwards compatibility yet").

### Decrypt Error Handling

`decryptDataWithReconstructedKey` must throw on:
- Ciphertext too short (< 33 + 12 + 16 = 61 bytes minimum for empty message)
- AEAD tag verification failure (tampered ciphertext, wrong key, tampered ephemeral pubkey)
- Invalid ephemeral public key point

## Key Files

- `packages/vinz/src/threshold.ts:59-75` — `encryptData` (replace XOR with AEAD encrypt)
- `packages/vinz/src/threshold.ts:137-155` — `decryptDataWithReconstructedKey` (replace XOR with AEAD decrypt, add length check)
- `packages/vinz/package.json` — add `@noble/ciphers` dependency
- `packages/vinz/test/vinz.spec.ts` — add AEAD-specific tests
- `docs/vinz.md:174-194` — update Encryption Scheme section

## Tests

### Round-trip tests
- Empty message (0 bytes)
- 1-byte message
- 31-byte message (under key size)
- 32-byte message (exactly key size — old bug boundary)
- 33-byte message (over key size — old bug boundary)
- 1000-byte message (large)

### Tampering tests
- Flip a byte in the ciphertext portion — must throw
- Flip a byte in the ephemeral public key — must throw (AEAD tag will fail because shared secret differs)
- Flip a byte in the AEAD tag — must throw
- Truncate ciphertext by 1 byte — must throw

### Integration
- Existing end-to-end DKG test already exercises encrypt/decrypt — it should continue to pass

## TODO

### Phase 1: Dependency and core implementation
- [ ] Add `@noble/ciphers` to `packages/vinz/package.json` dependencies and `yarn install`
- [ ] In `threshold.ts`, import `chacha20poly1305` from `@noble/ciphers/chacha`
- [ ] Replace XOR encryption in `encryptData` with ChaCha20-Poly1305 AEAD; wire format: `ephemeralPubKey || nonce(12 zero bytes) || chacha20poly1305.encrypt(plaintext)`
- [ ] Replace XOR decryption in `decryptDataWithReconstructedKey` with AEAD decrypt; add minimum length validation (61 bytes); parse nonce from wire format
- [ ] Verify existing tests still pass (`yarn test` in packages/vinz)

### Phase 2: New tests
- [ ] Add round-trip encrypt/decrypt tests for message lengths: 0, 1, 31, 32, 33, 1000
- [ ] Add tampering tests: corrupted ciphertext, corrupted ephemeral pubkey, corrupted tag, truncated ciphertext — all must throw
- [ ] Verify all tests pass

### Phase 3: Documentation
- [ ] Update docs/vinz.md Encryption Scheme section to reflect ChaCha20-Poly1305 AEAD, new wire format, and authentication guarantees
