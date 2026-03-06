description: Document BigInt timing side-channel limitations (T7)
dependencies: none
files: packages/vinz/src/helpers.ts, docs/vinz.md
----
Added documentation about the BigInt timing side-channel limitation in two places:

### Changes

**`packages/vinz/src/helpers.ts`** — JSDoc comments on `evaluatePolynomial` and `lagrangeInterpolateAtZero` noting that BigInt arithmetic and `etc.invert` are not constant-time, with cross-reference to docs.

**`docs/vinz.md`** — New "Known Limitations" subsection under "Cryptographic Foundation" covering:
- What the limitation is (BigInt and `etc.invert` are non-constant-time)
- Practical risk assessment (JS runtime noise, infrequent calls, attacker requirements)
- Why code mitigation isn't pursued (no CT exports from noble, WASM breaks cross-platform)
- Recommendation for high-security deployments (process isolation)

### Feasibility evaluation (constant-time alternatives)

- `@noble/secp256k1` `etc.mod` / `etc.invert` are raw BigInt — source explicitly comments `(non-CT)`
- `utils` namespace has no CT modular arithmetic
- WASM bigint would break pure-JS cross-platform design constraint
- Threat is theoretical given JS runtime noise and Vinz's infrequent call patterns
- **Conclusion:** Documentation-only; no code mitigation warranted

### Testing / validation

- Build passes
- All 48 tests pass
- No functional code changes — documentation only
- Verify JSDoc renders correctly on `evaluatePolynomial` and `lagrangeInterpolateAtZero`
- Verify "Known Limitations" section reads clearly in docs/vinz.md
