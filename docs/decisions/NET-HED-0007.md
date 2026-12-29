### NET-HED-0007 — Wallets warn on HTS issuer keys
- old: R6-9 · status: current · owner: no · date: 2026-10-07 · normative: networks/hedera.md#NET-HED-0007 · superseded-by: —

**Rule.** Wizards and wallets read every key of the HTS issuer and warn before a wrapper is created.
**Why.** A wipe key can erase the wrapper's underlying balance and a freeze, KYC or pause key can lock every holder; these keys cannot be blocked on chain because real HTS tokens such as Hedera USDC carry them.
**Cost if wrong.** A wrapper loses its backing or locks its holders without anyone having been told.
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 215.
