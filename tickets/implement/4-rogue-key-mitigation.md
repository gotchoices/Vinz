description: Add Schnorr proof-of-knowledge to DKG commitments to mitigate rogue-key attack
dependencies: none
files: packages/vinz/src/core-types.ts, packages/vinz/src/dkg-keyholder.ts, packages/vinz/src/helpers.ts, packages/vinz/test/vinz.spec.ts, docs/vinz.md
----

## Problem

A malicious participant who posts commitments last can observe all others' commitments and choose their polynomial such that the composite key corresponds to a secret they alone know. This is the "rogue-key" or "key cancellation" attack on Feldman VSS (threat T4).

## Solution: Schnorr Proof-of-Knowledge on C_0

Each participant must prove knowledge of the discrete log of their constant-term commitment `C_0 = G * a_0` when posting commitments. This is a standard Schnorr identification proof, non-interactive via Fiat-Shamir.

### Proof Generation (Phase 1 — PostCommitments)

After generating the polynomial and computing commitments:

1. Pick random nonce `k` (a valid secp256k1 scalar)
2. Compute `R = G * k`
3. Compute challenge `e = SHA-256(C_0_compressed || R_compressed)` interpreted as a scalar mod n
4. Compute `s = (k - e * a_0) mod n`
5. Attach proof `{ R: Uint8Array (compressed), s: bigint }` to the `KeyholderCommitments`

### Proof Verification (Phase 3 — VerifyShares, before share checks)

For each sender's commitments, before verifying individual shares:

1. Extract `C_0` (first commitment), `R`, and `s` from the sender's commitments
2. If proof is missing, reject
3. Compute `e = SHA-256(C_0_compressed || R_compressed)` interpreted as a scalar mod n
4. Check: `G * s + C_0 * e == R`
5. If check fails, reject with reason identifying the sender

### Type Changes

In `core-types.ts`, add a proof type and extend `KeyholderCommitments`:

```ts
/** Schnorr proof-of-knowledge of the discrete log of C_0 */
export type SchnorrPoKProof = {
	r: Uint8Array;  // R = G*k, compressed point (33 bytes)
	s: bigint;      // s = k - e*a_0 mod n
};

/** Public commitments made by a keyholder */
export type KeyholderCommitments = {
	id: string;
	idNum: bigint;
	commitments: Uint8Array[]; // [G*c0, G*c1, ..., G*ct-1]
	pokProof: SchnorrPoKProof; // Proof of knowledge of a_0
};
```

### Helper Functions

In `helpers.ts`, add:

- `generateSchnorrPoK(secret: bigint, commitment: Uint8Array): Promise<SchnorrPoKProof>` — generates the proof
- `verifySchnorrPoK(commitment: Uint8Array, proof: SchnorrPoKProof): Promise<boolean>` — verifies the proof

Both use `hashBytes` (SHA-256) for the Fiat-Shamir challenge, keeping crypto consistent with the rest of the codebase. These are `async` because `hashBytes` is async.

### Code Changes

**`dkg-keyholder.ts` — `computeKeyholderUpdate` PostCommitments case (~line 211):**
- After computing `commitmentsBytes`, call `generateSchnorrPoK(poly[0], commitmentsBytes[0])` to produce the proof
- Include `pokProof` in the `PostCommitmentsPayload`
- Note: `computeKeyholderUpdate` must become `async` (or the PoK generation must be synchronous). Since `hashBytes` is already async, the cleanest approach is to make `computeKeyholderUpdate` async. Alternatively, implement a synchronous hash path using `@noble/secp256k1`'s `etc.sha256` if available, or use `@noble/hashes/sha256` directly.

**Decision on sync vs async:** Check if `@noble/secp256k1` exposes a sync sha256. The `etc` namespace has `sha256Sync` when configured. The `multiformats` sha256 is async. To avoid making `computeKeyholderUpdate` async (which would be a significant API change), add a `hashBytesSync` helper using the `@noble/hashes/sha256` package (already a transitive dependency of `@noble/secp256k1`). If not available, use `@noble/secp256k1`'s `etc.sha256Sync` after configuring it via `etc.sha256Sync = ...`. The simplest path: import `sha256` from `@noble/hashes/sha256` for a sync hash, keeping the PoK functions synchronous. Check `package.json` for `@noble/hashes` — it's a dependency of `@noble/secp256k1` and should be available.

**`dkg-keyholder.ts` — `computeKeyholderUpdate` VerifyShares case (~line 260):**
- Before the share verification loop, iterate over all senders' commitments and verify each `pokProof`
- If any proof is missing or invalid, set `allValid = false` with appropriate reason and skip share verification

### Tests

Add to `vinz.spec.ts`:

- **"should include pokProof in PostCommitments payload"** — run PostCommitments, verify `payload.commitments.pokProof` exists with `r` (33-byte Uint8Array) and `s` (bigint)
- **"should reject commitments with invalid pokProof"** — run full DKG but tamper with one participant's `pokProof.s` before share verification; expect `verified: false` with reason mentioning the sender
- **"should reject commitments with missing pokProof"** — delete `pokProof` from one participant's commitments; expect `verified: false`
- **"should reject pokProof with wrong commitment point"** — swap `pokProof` from one participant onto another's commitments; expect `verified: false`
- **Existing E2E test should continue to pass** — the proof is generated and verified transparently

### Docs

Update `docs/vinz.md` Phase 1 section to mention the Schnorr PoK and its purpose.

## TODO

- [ ] Phase 1: Type and helper changes
  - [ ] Add `SchnorrPoKProof` type to `core-types.ts`
  - [ ] Add `pokProof` field to `KeyholderCommitments`
  - [ ] Add sync hash helper (`hashBytesSync`) or verify sync hash availability
  - [ ] Add `generateSchnorrPoK` and `verifySchnorrPoK` to `helpers.ts`
- [ ] Phase 2: Integration into DKG flow
  - [ ] Update PostCommitments case in `computeKeyholderUpdate` to generate proof
  - [ ] Update VerifyShares case in `computeKeyholderUpdate` to verify all proofs before share checks
- [ ] Phase 3: Tests
  - [ ] Test: valid PoK is included in PostCommitments payload
  - [ ] Test: invalid PoK (tampered s) causes verification failure
  - [ ] Test: missing PoK causes verification failure
  - [ ] Test: swapped PoK (wrong commitment) causes verification failure
  - [ ] Verify existing E2E test still passes
- [ ] Phase 4: Docs
  - [ ] Update docs/vinz.md Phase 1 section
