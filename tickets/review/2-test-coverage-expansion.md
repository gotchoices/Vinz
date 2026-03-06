description: Review expanded test coverage for edge cases, error paths, and adversarial scenarios
dependencies: none
files: packages/vinz/test/vinz.spec.ts
----
### Summary

Expanded test coverage in `vinz.spec.ts` from the original baseline to 75 passing tests. Tests cover the full DKG lifecycle plus edge cases, error paths, adversarial scenarios, and cryptographic correctness.

Shared test helpers (`runFullDKG`, `revealShares`) extract the full DKG ceremony to keep new tests DRY.

### Test categories

**Edge Cases**: t=1, t=n, n=1/t=1 degenerate case, large group (n=20/t=10), duplicate participant ID deduplication.

**Error Paths**: mismatched termsHash, keyholder already in error state, fewer-than-threshold shares, duplicate share IDs, truncated ciphertext, empty message roundtrip, invalid public key, oversized bigint in `bigintToBytes`, duplicate x / zero points in `lagrangeInterpolateAtZero`.

**Adversarial Scenarios**: corrupted shares detection, idempotent commitment posting, reconstruction with exactly/more-than threshold shares, `computeRevealShareUpdate` with prior error.

**Cryptographic Correctness**: all C(4,2)=6 subsets reconstruct same key, composite public key equals G * private_key, non-threshold subset produces wrong key, different threshold subsets from n=5 produce identical keys.

### Review checklist

- [ ] Tests are not tightly coupled to implementation details (test behavior, not internals)
- [ ] No redundant or overlapping tests
- [ ] Error assertions check specific error messages/types where appropriate
- [ ] Large-n test timeout (30s) is justified
- [ ] Shared helpers are correct and don't mask failures
- [ ] All edge case boundaries are meaningful
- [ ] README/docs are current with any new public API tested
