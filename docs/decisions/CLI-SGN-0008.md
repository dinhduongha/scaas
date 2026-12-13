### CLI-SGN-0008 — checkPayment pins expected token client-side
- old: CR-ADW-4 · status: current · owner: no · date: 2026-10-07 · normative: clients/signers-clientkeys.md#CLI-SGN-0008 · superseded-by: —

**Rule.** `checkPayment` pins the expected token client-side.
**Why.** The check took the amount and decimals from the caller and only checked that the token was not the account, so a server could substitute another token carrying the expected symbol.
**Source.** [history/specs/2026-10-03-blockchain-payments-addendum-wallets.md](../history/specs/2026-10-03-blockchain-payments-addendum-wallets.md) line 316.
