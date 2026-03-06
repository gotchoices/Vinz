description: Removed unnecessary @ts-ignore in initParticipantVerificationState
files: packages/vinz/src/dkg-state.ts
----
Removed the `@ts-ignore` directive from `initParticipantVerificationState` in `dkg-state.ts`.

### What was done
- Removed the `// @ts-ignore` comment that suppressed a non-existent type error
- `ParticipantVerificationState.verified` is typed `boolean | undefined`, so `verified: undefined` was always valid

### Review findings
- Build passes with no type errors
- All 48 tests pass
- No remaining `@ts-ignore` directives in the file
- No runtime behavior change; compile-time only fix
- The function is exercised in tests via `createInitialState` helper (`vinz.spec.ts:37`)
- Tests verify the `verified` field transitions from `undefined` to `true`/`false` during the DKG verification phase
