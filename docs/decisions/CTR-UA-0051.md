### CTR-UA-0051 — `bls12381-multi`: typed `registerBlsMulti`, no KEM or PQZ key, in SIGNING and MEMBER, no update path
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0051 · superseded-by: —

**Status.** BUILT on EVM (`e961a27d5`; the registration forms in the split library `UARegistryRegLib`, `383d1e2f8`). UNAUDITED.
**Why.** A group is one verifier call on chain, as MuSig2 / FROST, so it may sit in an `msig` without a level; immutable key
data is the id.
**Cost if wrong.** A new member set needs a new UA and a move of holdings.
**Source.** Owner 2026-11-19, the remaining questions as proposed: Q9 (`0x0121` in MEMBER), Q10 (no update path); the explicit ABI follows
[CTR-UA-0036](../contracts/accounts.md#CTR-UA-0036). The registry library split, candidate (2) by domain, the name
`UARegistryRegLib` (owner 2026-11-19, the more fitting name): every
`register*` form and the registration-bound helpers in `UARegistryRegLib` (built CoreLib 15,737 B, RegLib 30,157 B, AuxLib
35,417 B, `UARegistry` 33,293 B).
