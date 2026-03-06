description: Document BigInt timing side-channel limitations (T7)
dependencies: none
files: packages/vinz/src/helpers.ts, docs/vinz.md
----
### What was built

Documentation-only change covering the BigInt timing side-channel limitation in Vinz's cryptographic helpers.

### Key files

- **`packages/vinz/src/helpers.ts`** — JSDoc comments on `evaluatePolynomial` and `lagrangeInterpolateAtZero` noting non-constant-time BigInt arithmetic and `etc.invert`, with cross-reference to docs.
- **`docs/vinz.md`** — "Known Limitations" subsection under "Cryptographic Foundation" covering the limitation, practical risk assessment, rationale for documentation-only approach, and recommendation for high-security deployments.

### Testing

- No functional code changes — documentation only
- Build passes
- All 48 tests pass

### Review notes

- JSDoc correctly identifies both BigInt arithmetic and `etc.invert` as non-CT
- Documentation is well-placed under "Cryptographic Foundation", before "Post-Quantum Considerations"
- Risk assessment is accurate: JS runtime noise, infrequent calls, attacker requirements
- Correctly explains why code mitigation isn't pursued (no CT exports from noble, WASM breaks cross-platform)
- Actionable recommendation provided for high-security deployments (process isolation)
