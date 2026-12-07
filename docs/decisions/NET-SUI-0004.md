### NET-SUI-0004 — open_passkey requires an assertion
- old: RS7-2 · status: current · owner: no · date: 2026-10-03 · normative: networks/sui.md#NET-SUI-0004 · superseded-by: —

**Rule.** `open_passkey` requires an assertion; origin and rpIdHash come from that assertion.
**Why.** If anyone could set the relying-party hash and origin, an attacker could open the unique derived account for a victim's key with a wrong origin first, and that account could never sign.
**Cost if wrong.** Funds deposited into that account are stuck.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 273.
