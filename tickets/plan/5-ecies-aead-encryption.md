description: Replace XOR cipher with AEAD encryption and add ciphertext authentication
dependencies: none
files: packages/vinz/src/threshold.ts, packages/vinz/src/helpers.ts
----
The current ECIES implementation in `threshold.ts` uses a repeating XOR of SHA-256(sharedPoint) as the symmetric cipher. This has two problems:

1. For messages > 32 bytes the 32-byte key repeats, creating a classic repeating-key XOR vulnerability. Known plaintext at any offset reveals the key byte at that position mod 32.

2. There is no MAC or authentication tag. An attacker can flip arbitrary ciphertext bits and the corresponding plaintext bits flip — undetectable by the recipient.

### Design

Replace the XOR cipher with a proper AEAD construction. Preferred approach:

- Derive a 32-byte key from `SHA-256(sharedPoint_compressed)` (as today).
- Use that key with a **zero nonce** and AES-256-GCM or ChaCha20-Poly1305. A zero nonce is safe because each encryption uses a fresh ephemeral keypair, so the derived key is unique per ciphertext.
- The AEAD tag provides authentication, eliminating the need for a separate HMAC.

For cross-platform compatibility (browser, Node, React Native), consider:
- WebCrypto `AES-GCM` (available everywhere modern).
- Or a pure-JS ChaCha20-Poly1305 (e.g., `@noble/ciphers`).

Wire format becomes: `ephemeralPubKey (33 bytes) || nonce (12 bytes) || ciphertext || tag (16 bytes)`.

The `encryptData` and `decryptDataWithReconstructedKey` signatures should remain stable; only the internal encoding changes. Bump format version if needed for backwards compatibility.

### Threats addressed
- T2 (XOR key repetition)
- T3 (no ciphertext authentication)

### Key tests
- Round-trip encrypt/decrypt for messages of length 0, 1, 31, 32, 33, 1000
- Tampered ciphertext must throw on decrypt
- Tampered ephemeral public key must throw on decrypt
- Truncated ciphertext must throw on decrypt

TODO:
- [ ] Choose AEAD primitive (AES-GCM via WebCrypto vs @noble/ciphers)
- [ ] Implement new encrypt/decrypt internals
- [ ] Update wire format and document it
- [ ] Add tests for round-trip, tampering, and edge cases
- [ ] Update docs/vinz.md Encryption Scheme section
