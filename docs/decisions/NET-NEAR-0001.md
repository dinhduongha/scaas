### NET-NEAR-0001 — NEAR token: UA balances pooled in the token's own NEP-141 account
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0001 · superseded-by: —

**Rule.** The NEAR token keeps every UA balance in its UA ledger (`Ua` id → balance) and also, in sum, as the
NEP-141 balance of the token's own account (the UA pool, registered at `new`), as EVM's `UA_POOL`:
`ft_balance_of(token)` = the UA total, `ft_total_supply` = the sum of `ft_balance_of` over native accounts, the pool
included. A move with a UA side emits NEP-141 `ft_transfer` from / to the token account plus `"scaas"` `ua_transfer`;
a UA → UA move emits only `ua_transfer`. The token still refuses to be a payee or a native debit source (spec §2
row 12). Status: BUILT (near-algorand Task 4, commits `54b1cf6d` and `839142fc`). Controller call
2026-10-28, owner may override.
**Why.** NEP-141 indexers and wallets reconcile balances from `nep141` events and `ft_total_supply`; without the pool,
a native → UA move would look like a burn or leave the supply unbalanced (spec R6).
**Cost if wrong.** A different event / pool scheme: a token redeploy (all chains are test-only) and indexer changes.
**Source.** near-algorand Task 4 report (`.superpowers/sdd/2026-10-28-near-algorand/task-4-report.md`); spec
[2026-10-28-near-algorand-design.md](../superpowers/specs/2026-10-28-near-algorand-design.md) §3.2, R6.
