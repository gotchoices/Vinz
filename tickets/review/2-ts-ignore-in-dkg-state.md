description: Removed unnecessary @ts-ignore in initParticipantVerificationState
dependencies: none
files: packages/vinz/src/dkg-state.ts
----
Removed the `@ts-ignore` comment from `initParticipantVerificationState` in `dkg-state.ts`.

The `ParticipantVerificationState.verified` field is typed as `boolean | undefined`, so assigning `undefined` is already valid TypeScript. The `@ts-ignore` was masking this and could hide future type errors.

### What changed
- Removed lines 45-46 (comment + `@ts-ignore` directive) from `dkg-state.ts:initParticipantVerificationState`

### Validation
- Build passes with no type errors
- Addresses threat T11 (type safety suppression)

### Testing notes
- No runtime behavior change; this was a compile-time-only fix
- Verify that `initParticipantVerificationState` still returns `{ termsHash, participantId, verified: undefined }`
