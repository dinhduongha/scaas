### INT-ERP-0024 — Per-subject DEK; erasure destroys it
- old: R197 · status: current · owner: no · date: 2026-10-07 · normative: integration.md#INT-ERP-0024 · superseded-by: —

**Rule.** Salts and anchored payloads are encrypted under a per-subject data key (DEK); erasure destroys the DEK.
**Why.** Deleting rows alone leaves them in backups, and a plain hash of a sequential id is reversible; destroying the key makes every copy unreadable, backups included.
**Source.** [history/specs/2026-10-06-tender-sponsorship-shredding.md](../history/specs/2026-10-06-tender-sponsorship-shredding.md) line 224.
