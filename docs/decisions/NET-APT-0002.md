### NET-APT-0002 — Aptos Rejected table; scaas abort Reverted
- old: RS11-8(table) · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0002 · superseded-by: —

**Rule.** Aptos outcome classes: validation refusals free the lane; a `scaas` abort is `Reverted`.
**Why.** A validation refusal never enters the ledger and resending the same bytes never passes, so the job goes straight back to the queue; an abort from `scaas` means the subject's operation is wrong or already used.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 21.
