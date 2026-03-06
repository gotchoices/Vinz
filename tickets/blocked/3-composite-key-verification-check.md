description: Exclude failed-verification participants from composite public key calculation
dependencies: none
files: packages/vinz/src/threshold.ts, packages/vinz/src/dkg-state.ts, packages/vinz/src/dkg-keyholder.ts
----

## Summary

T8 (composite key ignores verification failures) is a real threat, but the proposed design has a semantic mismatch between the verification data model and the intended exclusion behavior. This needs resolution before implementation.

## The Problem

`participantVerifications[id].verified` records whether participant `id` successfully verified shares **they received** — it does NOT indicate whether participant `id`'s **sent** shares were valid. These are fundamentally different things.

### Scenario Walkthrough

Consider n=5, t=3. Participant M is malicious and sends a bad share to participant V:

1. Participants A, B, M, V, E all post valid commitments (Phase 1)
2. M sends a bad share to V; all other shares are valid (Phase 2)
3. Verification results (Phase 3):
   - A: `verified: true` (received valid shares from everyone)
   - B: `verified: true`
   - M: `verified: true` (received valid shares from everyone else)
   - **V: `verified: false`** (M's share didn't match M's commitment)
   - E: `verified: true`

Under the ticket's proposed logic, V (the *victim*) gets excluded from the composite key, while M (the *attacker*) remains included. This is backwards.

### Mathematical Mismatch

Even if we correctly identified which participant to exclude, there's a deeper issue. The verified participants' final shares already include the excluded participant's polynomial contribution:

```
S_k = P_A(k) + P_B(k) + P_M(k) + P_V(k) + P_E(k)    for each verified k
```

If we exclude V's commitment from the composite key:
```
PK' = C_{A,0} + C_{B,0} + C_{M,0} + C_{E,0} = G * (a_A + a_B + a_M + a_E)
```

But reconstructing from verified participants' final shares gives:
```
P(0) = a_A + a_B + a_M + a_V + a_E    (includes V's contribution)
```

The reconstructed private key **does not match** the reduced composite public key. Encrypt/decrypt fails.

## Questions to Resolve

### Q1: Should we exclude senders or receivers?

To address T8 properly, we need to know which **senders** had their shares rejected, not which **receivers** failed verification. This requires either:

- **Option A**: Structured complaint data — during verification, each participant reports which specific senders failed, not just a boolean. Then `calculateCompositePublicKey` excludes senders that were complained about by a quorum.
- **Option B**: A formal "complaint phase" (standard in robust DKG protocols like Pedersen DKG or GJKR) where participants publish complaints, disqualified senders are identified, and remaining participants recompute final shares excluding disqualified contributions.

### Q2: How do final shares get corrected?

If sender M is disqualified, verified participants need to subtract M's contribution from their final shares:
```
S_k' = S_k - P_M(k)
```

This requires each participant to retain individual verified shares (not just the sum) or re-derive `P_M(k)` from M's commitments using the public data. The current code discards individual shares after summing.

### Q3: Is a simpler approach acceptable?

A simpler (but less robust) option: if ANY participant fails verification, treat the entire DKG as failed. `calculateCompositePublicKey` returns `null` if any `verified === false`. This doesn't salvage partial DKGs but is safe and correct:

- No mathematical mismatch
- No attacker contribution in the key
- Forces restart with the bad actor identified and removed

This is the minimal safe fix and could be implemented now, with the more sophisticated complaint-based approach as a follow-up.

## Recommendation

Implement Q3 (fail-fast: return `null` if any verification failed) as a near-term fix, and create a separate plan ticket for a complaint phase (Options A/B from Q1) as a proper protocol enhancement.

## Original Ticket Context

From T8 in docs/threats.md: "A participant whose shares failed verification (indicating they may be malicious) still contributes to the composite public key."

The original TODO items were:
- Update `calculateCompositePublicKey` to check verification state
- Handle partial verification (some false, some true)
- Update existing tests that compute composite key
- Document behavior change in docs/vinz.md
