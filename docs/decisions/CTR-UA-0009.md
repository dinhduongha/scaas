### CTR-UA-0009 — Structures commit to members; verification goes two levels
- old: R297 · status: current · owner: no · date: 2026-10-07 · normative: contracts/accounts.md#CTR-UA-0009 · superseded-by: —

**Why.** Structures commit to sorted members and nest one level, which bounds gas and avoids cycles.
**Cost if wrong.** Two-level governance uses `SmartKeyAccount` or Safe as a member.
**Source.** `history/specs/2026-10-06-universal-account-design.md:159`

Change (2026-11-02, **owner ruling**, CTR-UA-0038): an `msig` may hold `msig` members, verification goes two levels only; "a member may not itself be a structure" goes. MuSig2 and FROST stay members. Bounded gas stays, and `SmartKeyAccount` or Safe as a member stays as another way.
