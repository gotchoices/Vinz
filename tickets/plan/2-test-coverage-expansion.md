description: Expand test coverage for edge cases, error paths, and adversarial scenarios
dependencies: none
files: packages/vinz/test/vinz.spec.ts
----
The test suite has good happy-path and basic failure-path coverage but is missing several important scenarios.

### Missing coverage areas

**Edge cases:**
- Threshold = 1 (single participant can reconstruct)
- Threshold = n (all participants required)
- Large n (e.g., 20 participants) — performance and correctness
- Single participant (n=1, t=1)
- Duplicate participant IDs in `createDKGTerms`

**Error paths:**
- `computeKeyholderUpdate` with mismatched `termsHash` (fatal error path)
- `computeKeyholderUpdate` when keyholder already in error state
- `reconstructPrivateKey` with fewer than threshold shares
- `reconstructPrivateKey` with duplicate share IDs
- `decryptDataWithReconstructedKey` with invalid/truncated ciphertext
- `encryptData` with empty message
- `encryptData` with invalid public key
- `bigintToBytes` overflow (bigint too large)
- `lagrangeInterpolateAtZero` with duplicate x values

**Adversarial scenarios:**
- Multiple participants submit bad shares (not just one)
- Participant posts commitments twice (idempotency)
- Participant posts shares before all commitments are in
- State view with extra/missing participants vs deal
- Reconstruction with exactly threshold shares vs more than threshold

**Cryptographic correctness:**
- Reconstruct with different subsets of threshold participants (all `C(n, t)` combinations for small n)
- Verify composite public key matches `G * reconstructed_private_key`
- Verify that non-threshold subsets cannot reconstruct

TODO:
- [ ] Add edge case tests
- [ ] Add error path tests
- [ ] Add adversarial scenario tests
- [ ] Add cryptographic correctness tests
