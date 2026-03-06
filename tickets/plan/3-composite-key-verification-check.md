description: Exclude failed-verification participants from composite public key calculation
dependencies: none
files: packages/vinz/src/threshold.ts, packages/vinz/src/dkg-state.ts
----
`calculateCompositePublicKey` sums all participants' constant-term commitments regardless of whether those participants passed share verification. A participant whose shares failed verification (likely malicious or faulty) still contributes to the composite key, potentially making it unusable or attacker-controlled.

### Design

`calculateCompositePublicKey` should accept the `DKGStateView` (as it does today) and consult `participantVerifications` to exclude participants whose `verified === false`. Participants whose `verified` is still `undefined` (haven't verified yet) should cause the function to return `null` (not ready).

An optional `requiredParticipantIds` parameter could allow the caller to specify which participants must be verified before the key is computed.

### Threats addressed
- T8 (composite key ignores verification failures)

### Key tests
- With all participants verified true, key matches current behavior
- With one participant verified false, that participant's commitment is excluded
- With any participant unverified (undefined), returns null
- Resulting key still enables encrypt/decrypt with the verified subset

TODO:
- [ ] Update `calculateCompositePublicKey` to check verification state
- [ ] Handle partial verification (some false, some true)
- [ ] Update existing tests that compute composite key
- [ ] Document behavior change in docs/vinz.md
