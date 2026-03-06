description: Replace XOR cipher with ChaCha20-Poly1305 AEAD in ECIES encryption
dependencies: @noble/ciphers
files: packages/vinz/src/threshold.ts, packages/vinz/src/share-crypto.ts, packages/vinz/package.json, packages/vinz/test/vinz.spec.ts, docs/vinz.md
----

## Summary

Replaced the repeating-key XOR cipher in ECIES encryption with ChaCha20-Poly1305 AEAD from `@noble/ciphers`. This eliminates known-plaintext attacks on messages > 32 bytes (XOR key repetition) and adds ciphertext authentication (bit-flipping, truncation detected and rejected).

### Wire Format

```
ephemeralPubKey (33 bytes) || nonce (12 bytes, zero) || ciphertext + tag (N + 16 bytes)
```

Total overhead: 61 bytes. Zero nonce is safe because each encryption uses a fresh ephemeral keypair, ensuring unique derived keys.

### Key Files

- `packages/vinz/src/threshold.ts` — `encryptData` and `decryptDataWithReconstructedKey` use `chacha20poly1305`. Decrypt validates minimum ciphertext length (61 bytes) and throws on AEAD tag failure.
- `packages/vinz/src/share-crypto.ts` — Per-share ECIES also uses ChaCha20-Poly1305 (same pattern, fixed 81-byte format for 32-byte share values).
- `packages/vinz/package.json` — `@noble/ciphers` dependency.
- `docs/vinz.md` — Encryption Scheme section, wire format, security properties, module dependency graph.

### Function Signatures

Unchanged — `encryptData(message, compositePublicKey)` and `decryptDataWithReconstructedKey(encryptedData, reconstructedPrivateKey)` have identical public signatures.

## Review Notes

### Code Quality
- **SPP**: Functions are focused — encrypt/decrypt each do one thing.
- **DRY**: `ZERO_NONCE` is defined independently in both `threshold.ts` and `share-crypto.ts`. Acceptable — they are independent modules with different wire formats and coupling them would be worse.
- **Security**: Zero nonce is safe with ephemeral keys; SHA-256 KDF is sufficient for high-entropy ECDH output; minimum length validation prevents underflow; `Point.fromHex` validates curve membership.
- **Error handling**: Invalid keys throw from `ensureValidPrivateKey`/`Point.fromHex`; tampered ciphertext throws from AEAD decrypt; short ciphertext caught explicitly with descriptive message.

### Documentation Fix (during review)
- Updated module dependency graph in `docs/vinz.md`: `threshold.ts` was missing `@noble/secp256k1`, `@noble/ciphers`, and `uint8arrays` from its dependency list.

## Testing

77 tests passing. AEAD-specific coverage:

- **Round-trip**: empty (0), 1, 31, 32, 33, 1000 bytes
- **Tampering**: corrupted ciphertext, corrupted ephemeral pubkey, corrupted AEAD tag, truncated ciphertext
- **Validation**: ciphertext < 61 bytes rejected with "too short"
- **Integration**: empty message length assertion (61 bytes), wrong-key decryption rejected by AEAD, end-to-end DKG encrypt/decrypt, exact-threshold and excess-threshold reconstruction
- **Cryptographic correctness**: all C(n,t) subsets reconstruct same key, fewer-than-threshold shares produce wrong key rejected by AEAD
