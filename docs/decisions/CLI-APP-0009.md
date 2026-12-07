### CLI-APP-0009 — Signing review from decoded bytes
- old: R158 · status: current · owner: no · date: 2026-10-06 · normative: clients/app.md#CLI-APP-0009 · superseded-by: —

**Why.** Extension wallets show hex for most families; the app's review is the only real check.
**Cost if wrong.** non-curated tokens take an explicit-add step.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 112.

Change (2026-10-31, owner, typed-signing): the review renders a portable UA record from its typed data, with the kind's name (kind table or `kindName`, CTR-UA-0035) beside the signed `uint16`, never a hash alone. Status: docs; built with the app round.
Change (2026-11-02, typed-signing CD; owner 2026-10-31 scope: every operation an EOA wallet sees; status: documented, the app review SPECIFIED, clientkeys built; the `main` merge commit is added when it lands): the review renders a named EVM operation from its typed struct field by field after `checkOp`, a confidential op with the real recipient and the hashed `proof`, a wrap order, a nested cancel and a `RelayFee` with the nested order or the target and call hash, never a bare digest.
