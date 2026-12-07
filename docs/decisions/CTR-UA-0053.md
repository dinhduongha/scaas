### CTR-UA-0053 — `bls12381-multi`: byte formats change everywhere at once
- old: — · status: current · owner: no · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0053 · superseded-by: —

**Status.** BUILT (the round's commits, [accounts.md §1.6.2](../contracts/accounts.md#bls12381-multi)).
**Why.** AGENTS.md: one byte format, one set of vectors, every language reads the same rows.
**Cost if wrong.** A client that reproduces bytes no other reads.
**Source.** Follows AGENTS.md. Owner rulings 2026-11-19 on its shape (all 10 choices approved): the plan's choices 3 (the
`0x0121` PoP and signature vectors in `groups.json` from ua-rs, key-data rows in `kinds.json` from clientkeys), 4
(`BlsMultiKeyData.sol` an internal library), 8 (the four Rust bindings one task) and 10 (rule ids final once, in the docs
task: `CTR-UA-0047` … `CTR-UA-0056`, no renumbering needed); M1 and M2 (approved as proposed: the ua-rs field
`BlsMultiSig.dropped`; the vector sections `blsMulti`, `blsMultiRegistrations`, `surplusForm`).
