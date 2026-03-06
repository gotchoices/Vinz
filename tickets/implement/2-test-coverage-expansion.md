description: Expand test coverage for edge cases, error paths, and adversarial scenarios
dependencies: none
files: packages/vinz/test/vinz.spec.ts
----
Added 22 new tests (48 total, up from 26) across four new describe blocks in `vinz.spec.ts`.

### What was built

**Shared test helpers** (`runFullDKG`, `revealShares`) — DRY extraction of the full DKG ceremony so new tests don't duplicate ceremony boilerplate.

**Edge Cases** (5 tests):
- `t=1` — any single participant can reconstruct
- `t=n` — all participants must cooperate
- `n=1, t=1` — degenerate single-participant case
- `n=20, t=10` — large group correctness and performance
- Duplicate participant IDs in `createDKGTerms` are deduplicated

**Error Paths** (9 tests):
- `computeKeyholderUpdate` with mismatched `termsHash` → fatal null
- `computeKeyholderUpdate` when keyholder already in error state → returns error state
- `reconstructPrivateKey` with fewer than threshold shares → throws
- `reconstructPrivateKey` with duplicate share IDs → throws
- `decryptDataWithReconstructedKey` with truncated ciphertext → throws
- `encryptData` / `decryptDataWithReconstructedKey` with empty message → roundtrips correctly
- `encryptData` with invalid public key → throws
- `bigintToBytes` with oversized bigint → throws
- `lagrangeInterpolateAtZero` with duplicate x values and zero points → throws

**Adversarial Scenarios** (4 tests):
- Multiple participants submit corrupted shares — detection on first bad share
- Idempotent commitment posting (double-post ignored)
- Reconstruction with exactly threshold shares
- Reconstruction with more than threshold shares
- `computeRevealShareUpdate` when keyholder has a prior error

**Cryptographic Correctness** (4 tests):
- All C(4,2)=6 subsets reconstruct the same private key
- Composite public key equals `G * reconstructed_private_key`
- Non-threshold subset (2 of 3) produces wrong key → cannot decrypt
- Different subsets of threshold shares from n=5 produce identical keys

### Testing notes
- All 48 tests pass: `yarn workspace @gotchoices/vinz test`
- Build clean: `yarn workspace @gotchoices/vinz build`
- Large-n test uses extended timeout (30s) for safety

TODO:
- [ ] Review test quality and coverage completeness
- [ ] Ensure no tests are tightly coupled to implementation details
- [ ] Verify docs are current
