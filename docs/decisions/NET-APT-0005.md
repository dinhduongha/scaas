### NET-APT-0005 — One derived Account per subject
- old: RS11-2 · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0005 · superseded-by: —

**Rule.** One derived `Account` object per subject holds every asset; its balance is the primary fungible store of the Account address — no internal ledger.
**Why.** A primary store is created for any address that receives an asset, so anything sent to the Account address, even before the Account exists, is spendable at once; one Account for every asset also means one key set and one rotation.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 651.
