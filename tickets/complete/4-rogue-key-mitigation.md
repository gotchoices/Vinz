description: Schnorr proof-of-knowledge on DKG commitments to mitigate rogue-key attack
dependencies: none
files: packages/vinz/src/core-types.ts, packages/vinz/src/helpers.ts, packages/vinz/src/dkg-keyholder.ts, packages/vinz/test/vinz.spec.ts, docs/vinz.md, packages/vinz/README.md
----

## What was built

Added a Schnorr proof-of-knowledge (PoK) to the DKG commitment phase (Phase 1) to mitigate the rogue-key / key cancellation attack (threat T4). Each participant now proves knowledge of the discrete log of their constant-term commitment `C_0` when posting commitments.

### Key files

- `core-types.ts` — `SchnorrPoKProof` type (`{ r: Uint8Array, s: bigint }`), required `pokProof` field on `KeyholderCommitments`
- `helpers.ts` — `generateSchnorrPoK` and `verifySchnorrPoK` (async, SHA-256 Fiat-Shamir challenge)
- `dkg-keyholder.ts` — Phase 1 (PostCommitments) generates proof; Phase 3 (VerifyShares) verifies all proofs before share verification
- `docs/vinz.md` — Phase 1 section updated, PoK helpers added to API summary
- `packages/vinz/README.md` — PostCommitments and VerifyShares descriptions updated

### Testing

5 dedicated tests in "Schnorr Proof-of-Knowledge (Rogue Key Mitigation)" describe block:

- Valid PoK in PostCommitments payload (shape + cryptographic verification)
- Invalid PoK (tampered `s`) → `verified: false` with "Invalid proof-of-knowledge"
- Missing PoK → `verified: false` with "Missing proof-of-knowledge"
- Swapped PoK between participants → `verified: false`
- Direct helper round-trip (valid, wrong commitment, tampered `s`)

All 77 tests pass. Build clean.

### Review notes

- Operator precedence in `generateSchnorrPoK` verified correct: `(k - (e * secret) % n + 2n) % n`
- Edge cases handled: `e === 0n` (degenerate challenge), `s === 0n` (noble/secp256k1 rejects `G.multiply(0n)`)
- PoK verification happens before any share decryption in Phase 3 — correct ordering
- `SchnorrPoKProof` type exported from barrel via `core-types.ts`; helper functions available via direct import from `helpers.ts`
- Minor docs fix applied: added `generateSchnorrPoK`/`verifySchnorrPoK` to the Helpers API summary table in `docs/vinz.md`
