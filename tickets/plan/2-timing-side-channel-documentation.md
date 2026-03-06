description: Document BigInt timing side-channel limitations and evaluate mitigations
dependencies: none
files: packages/vinz/src/helpers.ts, docs/vinz.md
----
`evaluatePolynomial` and `lagrangeInterpolateAtZero` in `helpers.ts` perform arithmetic on secret values using JavaScript `BigInt`, which is not constant-time. While `@noble/secp256k1` is careful about timing for curve operations, the Vinz helper functions are not.

### Threats addressed
- T7 (BigInt timing side-channel)

### Design

At minimum, document this limitation clearly in:
- `helpers.ts` JSDoc for the affected functions
- `docs/vinz.md` Cryptographic Foundation section

For a stronger mitigation, evaluate:
- Whether `@noble/secp256k1`'s `utils` module provides constant-time modular arithmetic that could replace raw BigInt ops
- Whether a WASM-based bigint library would be practical for the hot paths
- Whether the threat is realistic given Vinz's expected deployment contexts (the library is typically called infrequently, not in a tight loop)

TODO:
- [ ] Add documentation about timing limitations to helpers.ts and docs/vinz.md
- [ ] Evaluate feasibility of constant-time alternatives
- [ ] If feasible and worthwhile, create a follow-up implement ticket
