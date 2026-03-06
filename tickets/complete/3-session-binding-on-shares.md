description: Added termsHash to EncryptedShare for cross-session replay prevention (T5)
status: complete
files: packages/vinz/src/core-types.ts, packages/vinz/src/dkg-keyholder.ts, packages/vinz/test/vinz.spec.ts
----
## What was built

Added `termsHash: string` field to `EncryptedShare` to bind shares to a specific DKG session, preventing cross-session replay attacks.

- **core-types.ts**: `EncryptedShare` now includes `termsHash: string`
- **dkg-keyholder.ts Phase 2 (PostShares)**: Populates `termsHash` from `deal.termsHash` when creating shares
- **dkg-keyholder.ts Phase 3 (VerifyShares)**: Checks `receivedShare.termsHash === deal.termsHash` before the costly EC commitment verification; rejects with "Session binding mismatch from sender {id}"

## Testing

- Existing test verifies `termsHash` is set on each share after PostShares
- Dedicated test injects shares with wrong `termsHash`, confirms rejection before commitment check with correct error message
- Existing verification (pass/fail) and E2E DKG+crypto tests unaffected
- 48 tests passing, clean build

## Review notes

- Fail-fast: session binding check is placed before expensive EC math in Phase 3
- Single source of truth: `deal.termsHash` used consistently; no redundant hashing
- Minimal, focused change — no unnecessary additions
