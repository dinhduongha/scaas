### NET-TON-0019 — DEX keeps nothing not its own
- old: R10-17(cancel/fees) · status: current · owner: no · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0019 · superseded-by: —

**Rule.** The GRAM DEX keeps nothing that is not its own.
**Why.** Cancelling an unknown order kept the attached GRAM, and bounced payouts were added to fees that the admin can withdraw; a bounce body is cut to 256 bits and carries no destination, so refunds go through an admin call with an event trail instead of a per-owner debt table.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 250.
