### CLI-SGN-0045 — An `msig` UA has no KEM key, client side now; the registry and the record builders move in plan task T66b
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/signers-clientkeys.md#CLI-SGN-0045 · superseded-by: —

**Why.** An `msig` has no single key to decapsulate with; sealing to it means sealing to each accepted member. Owner 2026-11-05; MD-11 option (c), owner 2026-11-06: `kem_key` and the seal callers now, the record builders with the registry's own refusal, because the generators, the contract e2e and four binding suites build those records through the same builders while the registry still accepts them. Owner 2026-11-07 moved that step from 3c to plan task T66b on `ua-mtx-merge` and confirmed the rule.
**Cost if wrong.** Until T66b a registry can still store an `msig` KEM key, and the record builders still build one.
**Status.** BUILT for `kem_key` (T7 `4629d4fa`) and the seal callers (T8 `1da36807`, `Recipient::ua`); PLANNED for the record builders and CTR-UA-0032's registry refusal (T66b).
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §6.1; [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) MD-11; plan `2026-11-04-ua-mtx-merge.md` T66b on `ua-mtx-merge` (`d2552671`).
