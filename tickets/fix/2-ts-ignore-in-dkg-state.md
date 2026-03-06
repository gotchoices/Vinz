description: Remove unnecessary @ts-ignore in initParticipantVerificationState
dependencies: none
files: packages/vinz/src/dkg-state.ts
----
`dkg-state.ts:47` uses `@ts-ignore` to suppress a type error when initializing `verified: undefined`. However, `ParticipantVerificationState.verified` is typed as `boolean | undefined`, so `undefined` is already a valid value. The `@ts-ignore` is unnecessary and masks potential future type errors.

### Threats addressed
- T11 (type safety suppression)

TODO:
- [ ] Remove the `@ts-ignore` comment on line 46-47
- [ ] Verify build still passes
