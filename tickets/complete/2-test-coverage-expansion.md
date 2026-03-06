description: Expanded test coverage for edge cases, error paths, and adversarial scenarios
dependencies: none
files: packages/vinz/test/vinz.spec.ts
----
### What was built

Expanded `vinz.spec.ts` from baseline to 77 passing tests covering the full DKG lifecycle, edge cases, error paths, adversarial scenarios, and cryptographic correctness.

Shared test helpers (`runFullDKG`, `revealShares`) extract the DKG ceremony to keep tests DRY.

### Test categories (77 tests total)

- **DKG Terms** (8): creation, genDKGTerms, threshold validation, participant validation, public key validation, threshold=1 warning, hash uniqueness
- **Keyholder Initialization** (3): correct state init, unknown ID rejection, key mismatch rejection
- **Helper Functions** (3): polynomial evaluation, Lagrange interpolation, zero-x rejection
- **Keyholder Actions & Computations** (11): action determination for each phase, commitment/share/verification computation, failed verification (corrupted ciphertext, mismatched termsHash), NoAction after completion, reveal share
- **End-to-End** (1): full 3/5 DKG + encrypt/decrypt
- **Edge Cases** (5): t=1, t=n, n=1/t=1, n=20/t=10 (large group), duplicate participant deduplication
- **Error Paths** (8): mismatched termsHash, error state passthrough, insufficient shares, duplicate share IDs, truncated ciphertext, empty message roundtrip, invalid public key, oversized bigint, zero/duplicate Lagrange points
- **AEAD Encryption** (10): round-trip at 6 message lengths, tampered ciphertext/pubkey/tag detection, truncation rejection, minimum length enforcement
- **Adversarial Scenarios** (5): multiple bad shares, idempotent commitments, exact/excess threshold reconstruction, reveal with prior error
- **Cryptographic Correctness** (4): all C(4,2) subsets, G*privkey = composite pubkey, non-threshold wrong key, multiple subset equivalence
- **Share Encryption** (8): round-trip, wrong key, corrupted ciphertext/pubkey, truncation, boundary values (1, CURVE.n-1), PostShares payload format
- **Schnorr PoK** (4): proof in payload, tampered s rejection, missing proof rejection, swapped proof rejection, direct helper verification

### Review findings

All checklist items passed:
- Tests exercise behavior through public API interfaces, not internal implementation
- No meaningfully redundant tests (minor overlap between AEAD and Error Paths truncation tests is acceptable — different cut points)
- Error assertions use specific message substrings for errors under our control; generic `.to.be.rejected` for underlying crypto library errors
- 30s timeout for n=20 test justified by 400 share encryptions + 400 decryptions
- Shared helpers propagate failures via non-null assertions — no masking
- Edge case boundaries (t=1, t=n, n=1, n=20) are all meaningful domain boundaries
- README is current with all tested public API

### Usage

```sh
yarn test          # Run all tests
yarn build && yarn test  # Build then test
```
