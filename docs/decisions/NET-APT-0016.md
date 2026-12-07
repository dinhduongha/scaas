### NET-APT-0016 — pay_check view for unopened Account
- old: RS11-16 · status: current · owner: no · date: 2026-10-07 · normative: networks/aptos.md#NET-APT-0016 · superseded-by: —

**Why.** Aptos-node 9.6.0's REST `simulate` hangs on a transaction that both creates the Account object and spends from its pre-existing primary store (the real transaction runs normally); reported upstream if it persists. `relay_pay` runs every check (`pay_checked`) BEFORE opening the Account. BUILT; amended by NET-APT-0023.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 677.
