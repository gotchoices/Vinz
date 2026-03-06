description: Zero polynomial from private state after share distribution
dependencies: none
files: packages/vinz/src/dkg-keyholder.ts, packages/vinz/test/vinz.spec.ts
----
## Summary

After Phase 2 (share distribution), `nextPrivateState.polynomial` is now set to `null` in the `PostShares` case of `computeKeyholderUpdate`. This reduces the exposure window for the secret polynomial coefficients (including the constant term `a_0`, the participant's secret contribution).

A comment documents the intent and the caveat that JavaScript runtimes cannot guarantee the original memory is zeroed by GC.

### Threats addressed
- T6 (polynomial retained after use)

### Changes
- `dkg-keyholder.ts:254–256`: Replaced "Optional: discard polynomial" comment with actual nulling of `nextPrivateState.polynomial` plus explanatory comment.
- `vinz.spec.ts`: Added dedicated test "should discard polynomial after PostShares computation" and updated existing PostShares test to assert `polynomial` is null on the returned private state.

### Testing / Validation
- New test: After PostShares computation, `nextPrivateState.polynomial` is `null`
- Existing test updated: "should compute PostShares update" now asserts polynomial is null
- Phase 3 verification still succeeds (doesn't need polynomial) — covered by existing tests
- End-to-end DKG (3/5) still passes — covered by existing E2E test
- All 23 tests pass
