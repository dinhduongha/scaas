### NET-NEAR-0010 — NEAR: full NEP-141 / NEP-145 / NEP-148 interface with stated deviations
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0010 · superseded-by: —

**Rule.** Standard-compatible where possible (owner 2026-10-28: NEP-141 + NEP-145 + NEP-148). Deviations (controller
call, accepted by the owner, refined in Task 4): an unregistered receiver of `ft_transfer` / `ft_transfer_call` is
auto-registered from the attached deposit (≥ `storage_balance_bounds().min`, excess refunded); `min == max`;
`storage_withdraw` has `available` 0 and panics on any amount; `storage_unregister` panics when registered, `force`
included; a transfer to the token itself is refused everywhere; UA receivers use `transfer_to_ua`. Status: BUILT
(Task 4, commits `54b1cf6d`, `839142fc`).
**Why.** Records are permanent and the stake was usually the relayer's, so a holder cannot withdraw or unregister it;
auto-registration lets a relayer pay a first transfer in one call.
**Cost if wrong.** Wallets or DEXs that assume `storage_unregister` / `storage_withdraw` work fail closed (spec R6;
tests pin each deviation).
**Source.** spec §0, §3.2, R6; near-algorand Task 4 report (NEP deviations 1–5).
