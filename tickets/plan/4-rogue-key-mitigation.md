description: Mitigate rogue-key attack on DKG commitments via proof-of-knowledge or commit-reveal
dependencies: none
files: packages/vinz/src/dkg-keyholder.ts, packages/vinz/src/dkg-actions.ts, packages/vinz/src/core-types.ts
----
A malicious participant who posts commitments last can observe all others' commitments and choose their polynomial such that the composite key corresponds to a secret they know. This is the "rogue-key" or "key cancellation" attack on Feldman VSS.

### Design

Two standard mitigations:

**Option A: Schnorr proof-of-knowledge.** Each participant includes a Schnorr proof that they know the discrete log of their constant-term commitment `C_0 = G * a_0`. Verifiers check the proof before accepting the commitment. This is cryptographically stronger and is the standard approach in the literature.

The proof is: choose random `k`, compute `R = G * k`, compute `e = H(C_0 || R)`, compute `s = k - e * a_0 mod n`. Publish `(R, s)`. Verifier checks `G * s + C_0 * e == R`.

**Option B: Commit-then-reveal.** Phase 1 splits into two sub-phases:
1a. Each participant publishes `H(commitments)`.
1b. Once all hashes are collected, each participant reveals their actual commitments. Verifiers check against the hash.

This prevents the last-mover advantage but adds an extra round of communication.

Option A is preferred: one round, well-understood, and `@noble/secp256k1` provides the needed primitives.

### Threats addressed
- T4 (rogue-key attack)

### Key tests
- Valid proof-of-knowledge is accepted
- Invalid proof (wrong secret) is rejected
- Commitment without proof is rejected
- Proof with wrong commitment point is rejected

TODO:
- [ ] Choose between Schnorr PoK (Option A) and commit-reveal (Option B)
- [ ] Add proof generation to Phase 1 commitment computation
- [ ] Add proof verification to Phase 3 (or a new pre-verification step)
- [ ] Update `KeyholderCommitments` type to include proof data
- [ ] Update docs/vinz.md Phase 1 section
