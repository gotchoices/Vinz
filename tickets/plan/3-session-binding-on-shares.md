description: Add termsHash to EncryptedShare for cross-session replay prevention
dependencies: none
files: packages/vinz/src/core-types.ts, packages/vinz/src/dkg-keyholder.ts
----
`EncryptedShare` contains `sourceId`, `targetId`, and `encryptedShare` but no `termsHash`. If two DKG sessions share participant IDs and indices, a share from one session could be injected into another.

### Design

Add `termsHash: string` to `EncryptedShare`. During share distribution (`dkg-keyholder.ts` Phase 2), populate it from `deal.termsHash`. During share verification (Phase 3), check that the received share's `termsHash` matches the current session's `deal.termsHash` before performing the commitment check.

This is a small, low-risk change that closes a real protocol gap.

### Threats addressed
- T5 (no session binding on shares)

### Key tests
- Share with correct termsHash passes verification
- Share with mismatched termsHash is rejected before commitment check
- End-to-end DKG still works after the change

TODO:
- [ ] Add `termsHash` to `EncryptedShare` type
- [ ] Populate `termsHash` during share distribution
- [ ] Verify `termsHash` during share verification
- [ ] Update existing tests
