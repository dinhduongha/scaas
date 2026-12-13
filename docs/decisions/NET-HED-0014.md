### NET-HED-0014 — Hedera v2 wrappers: fail-closed HTS checks
- old: R144 · status: current · owner: no · date: 2026-10-06 · normative: networks/hedera.md#NET-HED-0014 · superseded-by: —

**Rule.** Hedera v2 wrappers check every underlying in `initialize`, fail-closed, through the HTS precompile `0x167`.
**Why.** An HTS underlying with any custom fee breaks a wrapper's reserve or makes `unwrap` revert (the hazard of NET-HED-0006), and checking inside `initialize` means a token whose legs cannot be checked or associated is never born.
**Source.** [history/specs/2026-10-06-token-wrappers-v2.md](../history/specs/2026-10-06-token-wrappers-v2.md) line 149.
