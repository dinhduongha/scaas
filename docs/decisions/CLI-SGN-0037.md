### CLI-SGN-0037 — Exchange-path orders: listed-pools toggle, cycle label, approve the puller, surplus check
- old: — · status: current · owner: no · date: 2026-10-08 · normative: clients/signers-clientkeys.md#CLI-SGN-0037 · superseded-by: —

**Why.** Clients expose the signer's `LISTED_POOLS` choice (default off), label and warn on cycle orders, send outside-token approvals to the `DexPuller` instead of the DEX, and check each `ExchangeLegSettled` against its `limitReceive`.
**Cost if wrong.** An approval to the DEX would reopen the theft path CTR-DEX-0022 closes; an unchecked settlement would hide a short payout.
**Source.** `history/specs/2026-10-08-dex-exchange-design.md` §3 DS-8.
