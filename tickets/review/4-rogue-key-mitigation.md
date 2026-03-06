description: Schnorr proof-of-knowledge on DKG commitments to mitigate rogue-key attack
dependencies: none
files: packages/vinz/src/core-types.ts, packages/vinz/src/helpers.ts, packages/vinz/src/dkg-keyholder.ts, packages/vinz/test/vinz.spec.ts, docs/vinz.md, packages/vinz/README.md
----

## Summary

Added a Schnorr proof-of-knowledge (PoK) to the DKG commitment phase to mitigate the rogue-key / key cancellation attack (threat T4). Each participant now proves knowledge of the discrete log of their constant-term commitment `C_0` when posting commitments.

### What was built

- **`SchnorrPoKProof` type** in `core-types.ts` — `{ r: Uint8Array, s: bigint }`
- **`pokProof` field** added to `KeyholderCommitments` (required)
- **`generateSchnorrPoK`** and **`verifySchnorrPoK`** helpers in `helpers.ts` — async, using existing `hashBytes` (SHA-256) for Fiat-Shamir challenge
- **PostCommitments** (Phase 1) now generates and attaches the PoK proof
- **VerifyShares** (Phase 3) now verifies all PoK proofs before proceeding to share verification; rejects with descriptive reasons on failure

### Key design decisions

- Functions are async (reusing existing `hashBytes` from multiformats/sha2) — `computeKeyholderUpdate` was already async
- Challenge: `e = SHA-256(C_0_compressed || R_compressed) mod n`
- Signature: `s = (k - e * a_0) mod n`
- Verification: `G * s + C_0 * e == R`

### Testing

4 new tests in the "Schnorr Proof-of-Knowledge (Rogue Key Mitigation)" describe block:

- **Valid PoK in PostCommitments payload** — checks proof shape and verifies it
- **Invalid PoK (tampered s)** — tampers `s += 1n`, expects `verified: false` with "Invalid proof-of-knowledge"
- **Missing PoK** — deletes `pokProof`, expects `verified: false` with "Missing proof-of-knowledge"
- **Swapped PoK** — swaps proofs between two participants, expects `verified: false`
- **Direct helper test** — exercises `generateSchnorrPoK`/`verifySchnorrPoK` with valid, wrong commitment, and tampered `s` cases

All 75 tests pass (including all existing E2E tests).

### Docs

- `docs/vinz.md` Phase 1 section updated with Schnorr PoK description
- `packages/vinz/README.md` updated to mention PoK in PostCommitments and VerifyShares
