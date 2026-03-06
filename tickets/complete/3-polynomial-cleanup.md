description: Zero polynomial from private state after share distribution
dependencies: none
files: packages/vinz/src/dkg-keyholder.ts, packages/vinz/test/vinz.spec.ts
----
## What was built

After Phase 2 (PostShares), `nextPrivateState.polynomial` is set to `null` in `computeKeyholderUpdate` to reduce the exposure window for secret polynomial coefficients (including `a_0`, the participant's secret contribution). Addresses threat T6 (polynomial retained after use).

### Key changes
- `dkg-keyholder.ts:255–257`: Nulls `nextPrivateState.polynomial` after share computation, with a comment noting the JS GC caveat.
- `KeyholderPrivateState.polynomial` type is `bigint[] | null`, already accommodating the null.

### Testing
- Dedicated test: "should discard polynomial after PostShares computation" — asserts polynomial is null on returned private state.
- Existing test: "should compute PostShares update" — also asserts polynomial is null after share distribution.
- E2E DKG (3/5) and Phase 3 verification tests still pass — downstream phases don't depend on the polynomial.
- All 48 tests pass; build clean.

### Review notes
- Shallow copy (`{ ...currentPrivateState }`) at line 185 ensures the caller's input state is never mutated.
- The guard at line 235 correctly errors out if PostShares is attempted without a polynomial.
- Minimal, targeted change — no unnecessary abstractions or over-engineering.
