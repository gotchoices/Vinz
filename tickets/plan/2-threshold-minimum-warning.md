description: Warn or prevent threshold=1 configuration which defeats threshold security
dependencies: none
files: packages/vinz/src/dkg-terms.ts
----
`createDKGTerms` allows `threshold >= 1`. A threshold of 1 means any single participant can unilaterally reconstruct the secret, defeating the purpose of threshold cryptography. This may be intentional for testing or degenerate use cases, but it should not be silent.

### Threats addressed
- T9 (threshold of 1 permitted)

### Design

Two options:
1. **Default minimum of 2** with an explicit opt-in for threshold=1 (e.g., an `allowSingleParticipantThreshold` flag).
2. **Console warning** when threshold=1, documenting that this provides no threshold security.

Option 2 is simpler and less breaking. The library is stateless and shouldn't throw for a technically valid configuration, but it should make the caller aware.

TODO:
- [ ] Add warning or opt-in gate for threshold=1
- [ ] Document the security implication in docs/vinz.md
- [ ] Add test that threshold=1 works but produces expected warning/behavior
