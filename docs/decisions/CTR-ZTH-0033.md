### CTR-ZTH-0033 — the SCaaS testnet is not a classical-Zether dev chain
- old: reorg:Q5(dev-chain) · status: superseded · owner: yes · date: 2026-10-07 · normative: — · superseded-by: CTR-ZTH-0052

**What it said.** The SCaaS testnet stayed off the classical-Zether dev-chain allowlist `{31337, 1337}` until the owner decided whether it counts as "dev".

Change (2026-10-31): owner ruling 2026-10-31 — classical Zether is open on every chain like PQZ (testnet 7622 and mainnet 22776); the dev-chain allowlist is removed, so the open question is answered; the factory kind gate `setKindEnabled` stays. Superseded by CTR-ZTH-0052. Status: done on branch `zether-ungate`.

**Why.** Open owner decision: the SCaaS testnet is not a classical-Zether dev chain until the owner decides.
**Cost if wrong.** Treating it as dev would put unaudited classical Zether on the shared private chain.
**Source.** `history/plans/2026-10-07-docs-reorg.md:1241`
