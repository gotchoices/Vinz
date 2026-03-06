description: Warn when threshold=1 is configured, which defeats threshold security
dependencies: none
files: packages/vinz/src/dkg-terms.ts, packages/vinz/test/vinz.spec.ts, docs/vinz.md
----

### Summary

Added a `console.warn` in `createDKGTerms` when `threshold === 1`, alerting that single-participant threshold defeats the purpose of threshold cryptography (threat T9). Since `genDKGTerms` delegates to `createDKGTerms`, it inherits the warning.

### Changes

- **`packages/vinz/src/dkg-terms.ts`** (line ~91): Added `console.warn` after the existing threshold validation when `threshold === 1`.
- **`docs/vinz.md`**: Added a "Warning" row to the Error Handling severity table.
- **`packages/vinz/test/vinz.spec.ts`**: Two new tests in the "DKG Terms" describe block:
  - `threshold=1` emits exactly one `console.warn` matching `/threshold.*1/i`
  - `threshold=2` emits no warnings

### Testing & Validation

- All 77 tests pass (`yarn workspace @gotchoices/vinz test`)
- `createDKGTerms(1, participants)` succeeds and emits warning
- `createDKGTerms(2, participants)` succeeds with no warning
- `genDKGTerms` inherits the warning (visible in test output from existing threshold=1 e2e test)
- Existing tests unaffected (warning goes to console, not thrown)
