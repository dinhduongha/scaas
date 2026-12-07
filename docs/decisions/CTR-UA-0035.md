### CTR-UA-0035 — kindName: the registry answers a kind id's name
- old: typed-signing:TS-D5 · status: current · owner: yes · date: 2026-10-31 · normative: contracts/accounts.md#CTR-UA-0035 · superseded-by: —

**Rule.** `UARegistry.kindName(uint16 kind) external pure returns (string)` = `UAKinds.name(kind)`, in `IUARegistry`. Every id of the kind table answers, enabled or not: a name table, not an enablement view. An unknown id reverts `UAKindUnknown(kind)` (the existing behaviour of `UAKinds.name`, no new path; controller call, the owner kept this default 2026-10-31, open question 6 of the plan); an app reads a revert as "unknown".
**Why.** Owner 2026-10-31: `kind` is `uint16` only in every signed record, no string field; the name is looked up, and a public view gives an app that lookup without a copy of the table.
**Cost if wrong.** A new kind needs a new generation anyway (CTR-UA-0005), so the table in the view cannot go stale on a deployed registry.
**Source.** owner 2026-10-31, plan `superpowers/plans/2026-10-31-typed-signing.md`. Status: built in typed-signing P3 (`test_kindNameEveryKind`, `test_kindNameUnknownReverts`). No wrapper exports it: kind names stay in `kind_info`. Soroban `kind_name(kind: u32) -> String` (`KindUnknown` panic) comes in `ua8-soroban`; every other family's UA round answers it in NET-ALL-0084.
