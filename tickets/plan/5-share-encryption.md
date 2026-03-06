description: Encrypt distributed shares to recipient public keys
dependencies: none
files: packages/vinz/src/core-types.ts, packages/vinz/src/dkg-keyholder.ts, packages/vinz/src/dkg-actions.ts
----
Shares are currently distributed as raw bigint values (`EncryptedShare.encryptedShare`). The field name says "encrypted" but the comment in `core-types.ts:18` says "Simulate encryption." A passive observer of the transport layer can collect all shares and reconstruct the secret.

### Design

Two viable approaches:

**Option A: Per-share ECIES encryption.** Each participant generates or provides a long-term public key for receiving shares. The sender encrypts `s_ij` to recipient `j`'s public key using the ECIES scheme (ideally the improved AEAD version from the sibling ticket). This is self-contained but adds a key-exchange prerequisite.

**Option B: Caller-guaranteed encrypted channels.** Document that the caller MUST provide confidential point-to-point channels. Rename `encryptedShare` to `share` and remove the misleading name. This is simpler but pushes the security burden entirely to the caller.

Option A is more robust and aligns with Vinz's "embeddable in any architecture" philosophy — it shouldn't depend on transport-layer guarantees for a critical security property.

Either way, `EncryptedShare` should include `termsHash` for session binding (see also the session-binding ticket).

### Threats addressed
- T1 (plaintext share distribution)

### Key tests
- Encrypted share can only be decrypted by the intended recipient
- Decryption with wrong key fails
- Corrupted ciphertext fails to decrypt
- Round-trip: encrypt share, decrypt, verify against commitment

TODO:
- [ ] Decide between Option A and Option B
- [ ] If Option A: define participant public key registration mechanism
- [ ] Update `EncryptedShare` type and share distribution logic
- [ ] Update share verification to decrypt before verifying
- [ ] Add `termsHash` to `EncryptedShare`
- [ ] Update docs/vinz.md
