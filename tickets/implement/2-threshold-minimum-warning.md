description: Warn when threshold=1 is configured, which defeats threshold security
dependencies: none
files: packages/vinz/src/dkg-terms.ts, packages/vinz/test/vinz.spec.ts, docs/vinz.md
----

### Context

`createDKGTerms` (which `genDKGTerms` delegates to) silently accepts `threshold === 1`. A threshold of 1 means any single participant can unilaterally reconstruct the secret, defeating the purpose of threshold cryptography. This addresses threat T9.

### Implementation

**In `packages/vinz/src/dkg-terms.ts` — `createDKGTerms` function (line ~52):**

After the existing threshold validation (`threshold > participantIds.length || threshold < 1`), add:

```ts
if (threshold === 1) {
	console.warn('Vinz: threshold=1 provides no threshold security — any single participant can reconstruct the secret.');
}
```

This goes in `createDKGTerms` only, since `genDKGTerms` calls it and will inherit the warning.

**In `docs/vinz.md` — Error Handling table:**

Add a row for the warning:

| **Warning** | `console.warn` | `threshold=1` — any single participant can reconstruct the secret |

**In `packages/vinz/test/vinz.spec.ts`:**

Add a test in the DKG Terms section that verifies:
1. `threshold=1` still works (creates a valid deal — already tested at line 722, but add explicit terms-level check)
2. `console.warn` is called with a message matching `/threshold.*1/i` or similar
3. `threshold=2` does NOT trigger a warning

Use `sinon` or manual spy on `console.warn`:
```ts
const original = console.warn;
const warnings: string[] = [];
console.warn = (...args: unknown[]) => { warnings.push(String(args[0])); };
try {
	// ... test ...
} finally {
	console.warn = original;
}
```

No external spy library needed — simple manual stub keeps dependencies minimal.

### Key tests

- `createDKGTerms(1, ['a', 'b', 'c'])` succeeds and emits a console.warn containing "threshold" and "1"
- `createDKGTerms(2, ['a', 'b', 'c'])` succeeds with no console.warn
- `genDKGTerms(3, 1)` also emits the warning (inherited)
- Existing threshold=1 end-to-end test (line 722) continues to pass

TODO:
- [ ] Add `console.warn` for `threshold === 1` in `createDKGTerms` in `packages/vinz/src/dkg-terms.ts`
- [ ] Add warning row to Error Handling table in `docs/vinz.md`
- [ ] Add test: threshold=1 emits console.warn
- [ ] Add test: threshold=2 does not emit console.warn
- [ ] Verify existing tests still pass (`yarn test` in packages/vinz)
