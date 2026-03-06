description: Zero polynomial from private state after share distribution
dependencies: none
files: packages/vinz/src/dkg-keyholder.ts
----
After Phase 2 (share distribution), the secret polynomial coefficients remain in `KeyholderPrivateState.polynomial`. The polynomial's constant term `a_0` is the participant's secret contribution. The code at `dkg-keyholder.ts:254` has a comment "Optional: discard polynomial" but never does so.

While JavaScript cannot guarantee cryptographic memory erasure (GC may have copied the object), setting `polynomial = null` after computing shares reduces the exposure window and signals intent.

### Threats addressed
- T6 (polynomial retained after use)

### Design

In the `PostShares` case of `computeKeyholderUpdate`, after computing all shares, set `nextPrivateState.polynomial = null`. This is a one-line change.

Document in the JSDoc that the polynomial is intentionally discarded after share distribution and that JavaScript runtimes cannot guarantee the original memory is zeroed.

### Key tests
- After Phase 2, `nextPrivateState.polynomial` is `null`
- Phase 3 verification still succeeds (it doesn't need the polynomial)
- End-to-end DKG still works

TODO:
- [ ] Set `nextPrivateState.polynomial = null` after computing shares
- [ ] Add/update test asserting polynomial is null after Phase 2
