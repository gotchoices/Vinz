description: Add termsHash to EncryptedShare for cross-session replay prevention
dependencies: none
files: packages/vinz/src/core-types.ts, packages/vinz/src/dkg-keyholder.ts, packages/vinz/test/vinz.spec.ts
----
## Summary

Added `termsHash: string` to `EncryptedShare` to bind shares to a specific DKG session, preventing cross-session replay attacks (T5).

### Changes

- **core-types.ts**: Added `termsHash: string` field to `EncryptedShare` type
- **dkg-keyholder.ts (Phase 2 - PostShares)**: Populates `termsHash` from `deal.termsHash` when creating shares
- **dkg-keyholder.ts (Phase 3 - VerifyShares)**: Checks `receivedShare.termsHash === deal.termsHash` before the commitment verification, rejecting with "Session binding mismatch" on failure

### Testing

- Existing test "should compute PostShares update" now verifies `termsHash` is set on each share
- New test "should reject shares with mismatched termsHash (session binding)" — injects shares with a wrong `termsHash`, confirms rejection before commitment check
- Existing tests for correct verification and failed verification (corrupted share value) still pass
- End-to-end DKG+crypto flow (3/5 threshold) passes
- All 24 tests pass

### Use cases for validation

- Share with correct `termsHash` passes verification (covered by existing successful verification tests)
- Share with mismatched `termsHash` is rejected before commitment check (new dedicated test)
- End-to-end DKG still works after the change (existing E2E test)
