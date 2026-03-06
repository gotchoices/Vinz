description: Warn when threshold=1 is configured, which defeats threshold security
dependencies: none
files: packages/vinz/src/dkg-terms.ts, packages/vinz/test/vinz.spec.ts, docs/vinz.md
----

### What was built

A `console.warn` in `createDKGTerms` (line 91-93 of `dkg-terms.ts`) when `threshold === 1`, alerting that single-participant threshold defeats the purpose of threshold cryptography (threat T9). `genDKGTerms` inherits the warning via delegation.

### Key files

- `packages/vinz/src/dkg-terms.ts` — warning at lines 91-93
- `packages/vinz/test/vinz.spec.ts` — two tests (lines 243-269): threshold=1 emits warning, threshold>1 does not
- `docs/vinz.md` — "Warning" row in Error Handling severity table (line 321)

### Testing

- All 77 tests pass
- Tests verify exact warning count (1 for threshold=1, 0 for threshold=2) and message content via regex
- Tests use `try/finally` to save/restore `console.warn`, preventing test pollution
- Existing e2e tests using threshold=1 naturally emit the warning with no breakage

### Review notes

- Warning is co-located with threshold validation — correct placement
- `console.warn` is cross-platform and non-throwing — right severity for an advisory
- No over-engineering: no custom logger, no config flag
- DRY: single site in `createDKGTerms`, inherited by `genDKGTerms`
